//! Qualification case expansion, consumer-role inheritance, and package classification tests.

use crate::artifact::{ArtifactKind, ArtifactRelation, ArtifactRelationship};
use crate::manifest::PackageResult;
use crate::plan::PlatformCell;
use crate::platform::{MatrixCell, Platform};
use crate::qualification::QualificationPhase;
use crate::release_tests::{cases, validate_observations};
use crate::verify::tests::{
    STABLE, artifact, final_set, observations, package_id, planned, qualification_fixture, rebind,
};

#[test]
fn shared_contract_has_exact_package_image_and_release_cases() -> anyhow::Result<()> {
    use crate::qualification::QualificationScope;
    let (plan, manifest) = qualification_fixture()?;
    let cases = cases(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let package_cases: Vec<_> = cases
        .iter()
        .filter(|case| case.requirement_id == "package-function")
        .collect();
    assert_eq!(package_cases.len(), 4);
    assert!(
        package_cases
            .iter()
            .all(|case| case.subjects.len() == 1 && case.platform.is_some())
    );
    assert!(
        cases
            .iter()
            .filter(|case| case.requirement_id.starts_with("image-"))
            .all(|case| case.platform.is_some_and(Platform::supports_images))
    );
    assert!(
        cases
            .iter()
            .find(|case| case.requirement_id == "staging-delivery")
            .unwrap()
            .platform
            .is_none()
    );
    // Native recovery remains a release obligation; operational recovery
    // exercises are admitted separately through the fitness requirements.
    let release_recovery: Vec<_> = cases
        .iter()
        .filter(|case| case.requirement_id.ends_with("-recovery") && case.target.is_none())
        .map(|case| case.requirement_id.as_str())
        .collect();
    assert_eq!(release_recovery, ["ability-native-recovery"]);
    let policy = &plan.qualification;
    assert!(
        policy
            .requirements
            .iter()
            .any(|gate| gate.scope == QualificationScope::Containers)
    );
    let records = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    validate_observations(
        &plan,
        &manifest,
        Some(STABLE),
        QualificationPhase::Staging,
        &records,
        "2026-09-01T00:00:02Z",
        None,
    )?;
    Ok(())
}

#[test]
fn package_cases_inherit_the_strongest_runtime_consumer_role() -> anyhow::Result<()> {
    use crate::qualification::{PackageRole, PackageRule};

    let (mut plan, mut manifest) = qualification_fixture()?;
    let dependency_name = "dependency";
    let dependency_id = |platform| format!("package/{dependency_name}/{platform}");

    let mut dependency_plan = plan.packages[0].clone();
    dependency_plan.name = dependency_name.to_owned();
    dependency_plan.platforms = Platform::ALL
        .into_iter()
        .map(|platform| PlatformCell {
            platform,
            decision: MatrixCell::Artifact {
                artifact: planned(&[dependency_id(platform)]),
            },
        })
        .collect();
    plan.packages.push(dependency_plan);
    plan.packages
        .sort_by(|left, right| left.name.cmp(&right.name));

    let dependency_result = PackageResult {
        name: dependency_name.to_owned(),
        platforms: Platform::ALL
            .into_iter()
            .map(|platform| PlatformCell {
                platform,
                decision: MatrixCell::Artifact {
                    artifact: final_set(&[dependency_id(platform)]),
                },
            })
            .collect(),
    };
    manifest.packages.push(dependency_result);
    manifest
        .packages
        .sort_by(|left, right| left.name.cmp(&right.name));

    for platform in Platform::ALL {
        let id = dependency_id(platform);
        let (artifact, _) = artifact(
            id.clone(),
            ArtifactKind::PackageNar,
            Some(platform),
            None,
            vec![
                ArtifactRelationship {
                    relation: ArtifactRelation::AuthenticatedBy,
                    target: "cache/example.narinfo".to_owned(),
                },
                ArtifactRelationship {
                    relation: ArtifactRelation::CorrespondingSource,
                    target: "source/example".to_owned(),
                },
                ArtifactRelationship {
                    relation: ArtifactRelation::LicensedBy,
                    target: "license/example".to_owned(),
                },
            ],
        )?;
        manifest.artifacts.push(artifact);
        manifest
            .artifacts
            .iter_mut()
            .find(|artifact| artifact.id == package_id(platform))
            .unwrap()
            .relationships
            .push(ArtifactRelationship {
                relation: ArtifactRelation::Contains,
                target: id,
            });
    }

    let policy = &mut plan.qualification;
    policy.package_rules = vec![
        PackageRule {
            name: dependency_name.to_owned(),
            role: PackageRole::GeneralCatalog,
            inherit_dependency_obligations: true,
            execution: None,
        },
        PackageRule {
            name: "example".to_owned(),
            role: PackageRole::SystemIntegrity,
            inherit_dependency_obligations: true,
            execution: None,
        },
    ];
    rebind(&mut plan)?;

    let cases = cases(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let dependency_cases = cases
        .iter()
        .filter(|case| {
            case.id
                .starts_with(&format!("package-function/{dependency_name}/"))
        })
        .collect::<Vec<_>>();

    assert_eq!(dependency_cases.len(), Platform::ALL.len());
    assert!(
        dependency_cases
            .iter()
            .all(|case| case.package_role == Some(PackageRole::SystemIntegrity))
    );

    Ok(())
}

#[test]
fn recovery_package_case_binds_the_matching_image_and_predecessor() -> anyhow::Result<()> {
    use crate::qualification::PackageExecution;

    let (mut plan, mut manifest) = qualification_fixture()?;
    let platform = Platform::X86_64Linux;
    let package = manifest
        .packages
        .iter_mut()
        .find(|package| package.name == "example")
        .unwrap();
    package.platforms.retain(|cell| cell.platform == platform);
    for cell in &mut plan
        .packages
        .iter_mut()
        .find(|package| package.name == "example")
        .unwrap()
        .platforms
    {
        if cell.platform != platform {
            cell.decision = MatrixCell::NotApplicable {
                rule: "recovery-execution-fixture".into(),
                reason: "This fixture exercises recovery on x86_64 Linux only.".into(),
            };
        }
    }
    let package_subjects = match &package.platforms[0].decision {
        MatrixCell::Artifact { artifact } => artifact.artifact_ids.clone(),
        MatrixCell::Blocked { .. } | MatrixCell::NotApplicable { .. } => unreachable!(),
    };
    let image = manifest
        .images
        .iter()
        .find(|image| image.system_variant == "server")
        .unwrap();
    let image_subjects = match &image
        .platforms
        .iter()
        .find(|cell| cell.platform == platform)
        .unwrap()
        .decision
    {
        MatrixCell::Artifact { artifact } => artifact.artifact_ids.clone(),
        MatrixCell::Blocked { .. } | MatrixCell::NotApplicable { .. } => unreachable!(),
    };
    let policy = &mut plan.qualification;
    policy
        .package_rules
        .iter_mut()
        .find(|rule| rule.name == "example")
        .unwrap()
        .execution = Some(PackageExecution::RecoveryImage {
        system_variant: "server".into(),
    });
    rebind(&mut plan)?;

    let expanded = cases(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let case = expanded
        .iter()
        .find(|case| case.id == "package-function/example/x86_64-linux")
        .unwrap();
    let mut expected = package_subjects;
    expected.extend(image_subjects);
    expected.sort();
    expected.dedup();

    assert_eq!(case.subjects, expected);
    assert_eq!(case.predecessor, plan.qualification_predecessor);

    let mut missing_predecessor = plan.clone();
    missing_predecessor.qualification_predecessor = None;
    assert!(
        cases(
            &missing_predecessor,
            &manifest,
            Some(STABLE),
            QualificationPhase::Staging,
        )
        .is_err()
    );
    let mut missing_image = manifest.clone();
    missing_image
        .images
        .retain(|image| image.system_variant != "server");
    assert!(
        cases(
            &plan,
            &missing_image,
            Some(STABLE),
            QualificationPhase::Staging,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn qualification_classifies_eligible_and_blocked_packages() -> anyhow::Result<()> {
    let (mut plan, _) = qualification_fixture()?;
    let mut excluded = plan.packages[0].clone();
    excluded.name = "excluded-source-component".into();
    for cell in &mut excluded.platforms {
        cell.decision = MatrixCell::NotApplicable {
            rule: "source-only".into(),
            reason: "Retained as source, never published as a package.".into(),
        };
    }
    plan.packages.push(excluded);

    // Classification covers the full inventory, including source-only roots.
    assert!(
        plan.qualification
            .validate_plan(&plan)
            .unwrap_err()
            .to_string()
            .contains("complete package inventory")
    );
    let mut classification = plan.qualification.package_rules[0].clone();
    classification.name = "excluded-source-component".into();
    plan.qualification.package_rules.push(classification);
    rebind(&mut plan)?;
    plan.qualification.validate_plan(&plan)?;

    // A classified blocked target still fails this profile's completeness floor.
    let added = plan.packages.last_mut().unwrap();
    added.platforms[0].decision = MatrixCell::Blocked {
        required_work: "Complete target support.".into(),
        failure_evidence: crate::digest::Sha256Digest::of_bytes(b"blocked"),
    };
    assert!(
        plan.qualification
            .validate_plan(&plan)
            .unwrap_err()
            .to_string()
            .contains("complete package matrix")
    );

    plan.packages.pop();
    plan.qualification
        .package_rules
        .retain(|rule| rule.name != "excluded-source-component");
    rebind(&mut plan)?;
    let mut unclassified = plan.packages[0].clone();
    unclassified.name = "unclassified-published-package".into();
    plan.packages.push(unclassified);
    assert!(
        plan.qualification
            .validate_plan(&plan)
            .unwrap_err()
            .to_string()
            .contains("complete package inventory")
    );
    Ok(())
}

#[test]
fn case_expansion_skips_unclassified_not_applicable_manifest_packages() -> anyhow::Result<()> {
    let (plan, mut manifest) = qualification_fixture()?;
    let mut build_input = manifest.packages[0].clone();
    build_input.name = "unclassified-build-input".into();
    for cell in &mut build_input.platforms {
        cell.decision = MatrixCell::NotApplicable {
            rule: "package-build-input-only/v1".into(),
            reason: "This derivation is a build or test input, not a public package root.".into(),
        };
    }
    manifest.packages.push(build_input);

    cases(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;

    let artifact_cell = manifest.packages[0].platforms[0].decision.clone();
    let published = manifest.packages.last_mut().unwrap();
    published.platforms[0].decision = artifact_cell;
    assert!(
        cases(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)
            .unwrap_err()
            .to_string()
            .contains("criticality classification")
    );
    Ok(())
}

#[test]
fn qualification_binds_private_plan_without_requesting_it_as_a_public_object() -> anyhow::Result<()>
{
    let (plan, manifest) = qualification_fixture()?;
    let private_plan = manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == ArtifactKind::ReleasePlan)
        .unwrap();
    let mut changed_plan = plan.clone();
    changed_plan.version = "2026.9.1".into();
    changed_plan.release_id = "release-2026.9.1".into();
    changed_plan.source.source_tag = "release/2026.9.1".into();
    for phase in [
        QualificationPhase::Build,
        QualificationPhase::Staging,
        QualificationPhase::Rollout,
        QualificationPhase::Complete,
    ] {
        let original = cases(&plan, &manifest, Some(STABLE), phase)?;
        let changed = cases(&changed_plan, &manifest, Some(STABLE), phase)?;
        assert!(!original.is_empty());
        for (before, after) in original.iter().zip(&changed) {
            assert!(!before.subjects.contains(&private_plan.id));
            assert_ne!(before.digest()?, after.digest()?);
        }
    }
    Ok(())
}
