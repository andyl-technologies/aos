//! Tests early binding of published package cells to their execution images.

use super::{K3sTopology, PackageExecution, PackageRole, PackageRule};
use crate::plan::ReleasePlan;
use crate::platform::{MatrixCell, Platform};

fn execution_plan(execution: PackageExecution) -> anyhow::Result<ReleasePlan> {
    let (mut plan, _) = crate::verify::tests::qualification_fixture()?;
    let package = &mut plan.packages[0];
    for cell in &mut package.platforms {
        if !cell.platform.supports_images() {
            cell.decision = MatrixCell::NotApplicable {
                rule: "linux-execution-fixture".into(),
                reason: "This fixture publishes the specialized package only on Linux.".into(),
            };
        }
    }

    let original_name = package.name.clone();
    let topology = match &execution {
        PackageExecution::K3sFleet { topology, .. } => Some(*topology),
        PackageExecution::RecoveryImage { .. } => None,
    };
    if topology.is_some() {
        package.name = "k3s".into();
    }
    let template = package.clone();
    let policy = &mut plan.qualification;
    let rule = policy
        .package_rules
        .iter_mut()
        .find(|rule| rule.name == original_name)
        .unwrap();
    rule.name = template.name.clone();
    rule.execution = Some(execution);

    if let Some(topology) = topology {
        for name in topology.packages().iter().filter(|name| **name != "k3s") {
            let mut companion = template.clone();
            companion.name = (*name).into();
            plan.packages.push(companion);
            policy.package_rules.push(PackageRule {
                name: (*name).into(),
                role: PackageRole::QualifiedWorkload,
                inherit_dependency_obligations: true,
                execution: None,
            });
        }
    }
    crate::verify::tests::rebind(&mut plan)?;
    Ok(plan)
}

fn executions() -> [PackageExecution; 2] {
    [
        PackageExecution::RecoveryImage {
            system_variant: "server".into(),
        },
        PackageExecution::K3sFleet {
            system_variant: "server".into(),
            topology: K3sTopology::CombinedWorker,
        },
    ]
}

#[test]
fn published_execution_images_must_exist_before_building() -> anyhow::Result<()> {
    for execution in executions() {
        let mut plan = execution_plan(execution)?;
        plan.validate()?;

        plan.images[0].system_variant = "another-image".into();

        let error = plan.validate().unwrap_err().to_string();
        assert!(error.contains("requires execution image server"), "{error}");
    }
    Ok(())
}

#[test]
fn execution_image_requires_every_published_package_platform() -> anyhow::Result<()> {
    for execution in executions() {
        let mut plan = execution_plan(execution)?;
        plan.validate()?;
        plan.images[0]
            .platforms
            .retain(|cell| cell.platform != Platform::Aarch64Linux);

        let error = plan
            .qualification
            .validate_plan(&plan)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("requires execution image server for aarch64-linux"),
            "{error}"
        );
    }
    Ok(())
}

#[test]
fn blocked_package_cells_do_not_require_an_execution_image() -> anyhow::Result<()> {
    let mut plan = execution_plan(executions()[0].clone())?;
    for cell in &mut plan.packages[0].platforms {
        if cell.platform.supports_images() {
            cell.decision = MatrixCell::Blocked {
                required_work: "Complete the fixture's Linux package support.".into(),
                failure_evidence: crate::digest::Sha256Digest::of_bytes(b"fixture-blocked"),
            };
        }
    }
    plan.images[0].system_variant = "another-image".into();

    let policy = &plan.qualification;
    policy.validate_package_execution_images(&plan)?;
    // The soak profile of production/stable still requires a complete matrix.
    assert!(
        plan.validate()
            .unwrap_err()
            .to_string()
            .contains("requires a complete package matrix")
    );
    Ok(())
}

#[test]
fn packages_only_plan_validates_without_images_unless_complete_matrix_required()
-> anyhow::Result<()> {
    // Complete-matrix destination (production/stable with soak profile) must
    // still fail closed when `images` is empty.
    let (mut complete_plan, _) = crate::verify::tests::qualification_fixture()?;
    complete_plan.images.clear();
    let complete_err = complete_plan
        .validate()
        .expect_err("complete-matrix plan must reject empty images")
        .to_string();
    assert!(
        complete_err.contains("Linux image matrix"),
        "unexpected error: {complete_err}"
    );

    // Testing-tier destination (andyl/experimental with `build` profile,
    // `require_complete_matrix = false`) accepts `images: []` even when
    // package rules declare execution images, and manifest/case expansion
    // skips image-only qualification cases cleanly.
    let (mut pkg_only_plan, mut manifest) = crate::verify::tests::qualification_fixture()?;
    pkg_only_plan.registry = crate::registry::EXPERIMENTAL_REGISTRY.into();
    pkg_only_plan.version = "2026.10.0-dev.20261001.1".into();
    pkg_only_plan.release_id = "release-2026.10.0-dev.20261001.1".into();
    pkg_only_plan.source.source_tag = "release/2026.10.0-dev.20261001.1".into();
    pkg_only_plan.release_class = crate::plan::ReleaseClass::Edge;
    for signer in &mut pkg_only_plan.signers {
        if signer.role == crate::signing::SignerRole::TufStable {
            signer.role = crate::signing::SignerRole::TufEdge;
        }
    }
    if let Some(pred) = &mut pkg_only_plan.qualification_predecessor {
        pred.registry = crate::registry::EXPERIMENTAL_REGISTRY.into();
    }
    pkg_only_plan.destinations = crate::plan::planned_destinations(
        &pkg_only_plan.qualification,
        &pkg_only_plan.registry,
        &[crate::plan::RequestedDestination {
            surface: crate::plan::SurfaceRole::Production,
            channel: "edge".into(),
            effective: None,
        }],
        None,
    )?;
    pkg_only_plan.qualification.package_rules[0].execution =
        Some(PackageExecution::RecoveryImage {
            system_variant: "server".into(),
        });
    pkg_only_plan.images.clear();
    crate::verify::tests::rebind(&mut pkg_only_plan)?;

    assert!(!pkg_only_plan.requires_complete_matrix());
    pkg_only_plan.validate()?;

    let plan_bytes = crate::canonical::to_vec(&pkg_only_plan)?;
    let plan_digest = crate::digest::Sha256Digest::of_bytes(&plan_bytes);
    manifest.registry = pkg_only_plan.registry.clone();
    manifest.version = pkg_only_plan.version.clone();
    manifest.release_id = pkg_only_plan.release_id.clone();
    manifest.release_class = pkg_only_plan.release_class;
    manifest.plan_digest = plan_digest;
    manifest.images.clear();
    manifest.artifacts.retain(|artifact| {
        !matches!(
            artifact.kind,
            crate::artifact::ArtifactKind::Image
                | crate::artifact::ArtifactKind::OciIndex
                | crate::artifact::ArtifactKind::OciManifest
                | crate::artifact::ArtifactKind::OciBlob
        )
    });
    if let Some(plan_artifact) = manifest
        .artifacts
        .iter_mut()
        .find(|artifact| artifact.kind == crate::artifact::ArtifactKind::ReleasePlan)
    {
        plan_artifact.size_bytes = u64::try_from(plan_bytes.len())?;
        plan_artifact.sha256 = plan_digest;
    }
    manifest.validate(&pkg_only_plan)?;

    let staging_cases = crate::release_tests::cases(
        &pkg_only_plan,
        &manifest,
        Some("production/edge"),
        crate::qualification::QualificationPhase::Staging,
    )?;
    assert!(staging_cases.is_empty());
    Ok(())
}
