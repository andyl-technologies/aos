//! Unit tests for package and derivation release inventories.

use super::*;

const SOURCE_PATH: &str = "/nix/store/cccccccccccccccccccccccccccccccc-example-source";

fn decision(platform: Platform) -> InventoryPlatformCell {
    InventoryPlatformCell {
        platform,
        decision: InventoryDecision::Eligible {},
    }
}

#[test]
fn native_release_models_reject_legacy_contract_slots() {
    let mut package = serde_json::json!({
        "name":"example", "publication":null, "source_store_paths":[],
        "derivation":"/nix/store/11111111111111111111111111111111-example.drv", "outputs":[]
    });
    assert!(serde_json::from_value::<DerivationPackage>(package.clone()).is_ok());
    package["contract"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<DerivationPackage>(package).is_err());

    let mut planned = serde_json::json!({"artifacts":[]});
    assert!(serde_json::from_value::<PlannedArtifactSet>(planned.clone()).is_ok());
    planned["package_contract"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<PlannedArtifactSet>(planned).is_err());

    let mut finalized = serde_json::json!({"artifact_ids":[]});
    assert!(serde_json::from_value::<crate::manifest::FinalArtifactSet>(finalized.clone()).is_ok());
    finalized["package_contract"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<crate::manifest::FinalArtifactSet>(finalized).is_err());
}

#[test]
fn inventory_accepts_target_policy_decision_shape() -> Result<()> {
    let eligible = serde_json::from_value::<InventoryDecision>(serde_json::json!({
        "state": "eligible"
    }))?;
    let not_applicable = serde_json::from_value::<InventoryDecision>(serde_json::json!({
        "state": "not-applicable",
        "rule": "recipe-policy/v1",
        "reason": "The recipe constraints exclude the selected target"
    }))?;

    validate_decision(&eligible)?;
    validate_decision(&not_applicable)?;
    Ok(())
}

#[test]
fn inventory_materializes_the_closed_plan_matrix() -> Result<()> {
    let inventory = PackageInventoryV1 {
        schema_version: PACKAGE_INVENTORY_V1.to_owned(),
        platforms: Platform::ALL.to_vec(),
        packages: vec![InventoryPackage {
            name: "example".to_owned(),
            platforms: Platform::ALL.into_iter().map(decision).collect(),
        }],
    };
    let mut derivations = Platform::ALL
        .into_iter()
        .map(|platform| DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform,
            packages: vec![DerivationPackage {
                name: "example".to_owned(),
                source_store_paths: vec![SOURCE_PATH.to_owned()],
                publication: Some(PackagePublicationMetadata {
                    output_packages: Default::default(),
                    version: "1.0.0".to_owned(),
                    description: "Example package".to_owned(),
                    homepage: Some("https://example.invalid".to_owned()),
                    license_expression: "Apache-2.0".to_owned(),
                    maintainers: vec!["Example Maintainer".to_owned()],
                }),
                derivation: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example.drv".to_owned(),
                outputs: vec![
                    DerivationOutput {
                        deployment: None,
                        name: "out".to_owned(),
                        derivation: Some(
                            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example.drv".to_owned(),
                        ),
                        output: Some("out".to_owned()),
                        store_path: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-example"
                            .to_owned(),
                    },
                    DerivationOutput {
                        deployment: None,
                        name: "module".to_owned(),
                        derivation: None,
                        output: None,
                        store_path: "/nix/store/dddddddddddddddddddddddddddddddd-example-module"
                            .to_owned(),
                    },
                ],
                deployment: Some(DerivationArtifact {
                    derivation:
                        "/nix/store/11111111111111111111111111111111-example-deployment.drv"
                            .to_owned(),
                    output: "out".to_owned(),
                    store_path: "/nix/store/ffffffffffffffffffffffffffffffff-example-deployment"
                        .to_owned(),
                }),
                module_documentation: Some(DerivationArtifact {
                    derivation:
                        "/nix/store/22222222222222222222222222222222-example-documentation.drv"
                            .to_owned(),
                    output: "out".to_owned(),
                    store_path: "/nix/store/gggggggggggggggggggggggggggggggg-example-documentation"
                        .to_owned(),
                }),
                qualification: None,
            }],
        })
        .collect::<Vec<_>>();
    let plan = inventory.package_plan(&derivations)?;
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].platforms.len(), 4);
    let MatrixCell::Artifact { artifact } = &plan[0].platforms[0].decision else {
        panic!("eligible fixture should produce an artifact plan");
    };
    assert_eq!(artifact.artifacts.len(), 3);
    assert_eq!(
        artifact.artifacts[0].id,
        "package/example/x86_64-linux/deploymentArtifact"
    );
    assert_eq!(artifact.artifacts[0].output.as_deref(), Some("out"));
    assert_eq!(
        artifact.artifacts[0].store_path.as_deref(),
        Some("/nix/store/ffffffffffffffffffffffffffffffff-example-deployment")
    );
    assert_eq!(
        artifact.artifacts[1].id,
        "package/example/x86_64-linux/documentationArtifact"
    );
    assert_eq!(artifact.artifacts[2].id, "package/example/x86_64-linux/out");
    assert_eq!(
        plan[0]
            .publication
            .as_ref()
            .map(|value| value.version.as_str()),
        Some("1.0.0")
    );
    assert!(plan[0].platform_versions.is_empty());

    // Independently built runtime outputs preserve their owning derivation
    // and actual output name, even when the logical package name differs.
    let utilities = "/nix/store/33333333333333333333333333333333-utilities.drv";
    let mut independent = derivations.clone();
    independent[0].packages[0].outputs.push(DerivationOutput {
        name: "bin".into(),
        derivation: Some(utilities.into()),
        output: Some("out".into()),
        store_path: "/nix/store/44444444444444444444444444444444-utilities".into(),
        deployment: None,
    });
    let independent_plan = inventory.package_plan(&independent)?;
    let MatrixCell::Artifact { artifact } = &independent_plan[0].platforms[0].decision else {
        panic!("independent output should produce an artifact plan");
    };
    let bin = artifact
        .artifacts
        .iter()
        .find(|artifact| artifact.id.ends_with("/bin"))
        .context("planned independent bin output")?;
    assert_eq!(bin.derivation.as_deref(), Some(utilities));
    assert_eq!(bin.output.as_deref(), Some("out"));

    // Deferral suppresses exactly one cell and forbids evaluating its roots.
    let mut deferred_inventory = inventory.clone();
    deferred_inventory.packages[0].platforms[1].decision = InventoryDecision::Blocked {
        rule: "platform-release-deferred/v1".into(),
        reason: "Release publication is deferred on this platform".into(),
    };
    let mut deferred_derivations = derivations.clone();
    deferred_derivations[1].packages.clear();
    let deferred_plan = deferred_inventory.package_plan(&deferred_derivations)?;
    assert!(matches!(
        deferred_plan[0].platforms[1].decision,
        MatrixCell::Blocked { .. }
    ));
    for index in [0, 2, 3] {
        assert_eq!(deferred_plan[0].platforms[index], plan[0].platforms[index]);
    }
    assert!(deferred_inventory.package_plan(&derivations).is_err());

    for target in &mut derivations {
        if !target.platform.supports_images() {
            target.packages[0].publication.as_mut().unwrap().version = "0.9.0".into();
        }
    }
    let plan = inventory.package_plan(&derivations)?;
    assert_eq!(plan[0].version_for(Platform::X86_64Linux), Some("1.0.0"));
    assert_eq!(plan[0].version_for(Platform::Aarch64Linux), Some("1.0.0"));
    assert_eq!(plan[0].version_for(Platform::X86_64Darwin), Some("0.9.0"));
    assert_eq!(plan[0].version_for(Platform::Aarch64Darwin), Some("0.9.0"));
    assert_eq!(plan[0].platform_versions.len(), 2);

    let bytes = crate::canonical::to_vec(&plan[0])?;
    let decoded: PackagePlan = crate::canonical::from_slice(&bytes, "package plan")?;
    assert_eq!(decoded, plan[0]);

    derivations[3].packages[0]
        .publication
        .as_mut()
        .unwrap()
        .license_expression = "GPL-3.0-only".into();
    assert!(inventory.package_plan(&derivations).is_err());
    Ok(())
}

#[test]
fn inventory_rejects_policy_inputs_on_eligible_decisions() {
    let decision = serde_json::from_value::<InventoryDecision>(serde_json::json!({
        "state": "eligible",
        "role": "public-package"
    }));

    assert!(decision.is_err());
}

#[test]
fn inventory_rejects_implicit_or_reordered_targets() {
    let inventory = PackageInventoryV1 {
        schema_version: PACKAGE_INVENTORY_V1.to_owned(),
        platforms: Platform::LINUX.to_vec(),
        packages: Vec::new(),
    };
    assert!(inventory.validate().is_err());
}

#[test]
fn inventory_validates_the_exact_selected_platform_roster() -> Result<()> {
    let inventory = PackageInventoryV1 {
        schema_version: PACKAGE_INVENTORY_V1.to_owned(),
        platforms: vec![Platform::X86_64Linux],
        packages: vec![InventoryPackage {
            name: "example".to_owned(),
            platforms: vec![decision(Platform::X86_64Linux)],
        }],
    };

    inventory.validate_for_platforms(&[Platform::X86_64Linux])?;
    assert!(inventory.validate().is_err());
    assert!(inventory.validate_for_platforms(&[]).is_err());
    assert!(
        inventory
            .validate_for_platforms(&[Platform::X86_64Linux, Platform::X86_64Linux])
            .is_err()
    );
    Ok(())
}

#[test]
fn inventory_rejects_publishable_package_without_source_evidence() {
    let inventory = PackageInventoryV1 {
        schema_version: PACKAGE_INVENTORY_V1.to_owned(),
        platforms: Platform::ALL.to_vec(),
        packages: vec![InventoryPackage {
            name: "example".to_owned(),
            platforms: Platform::ALL.into_iter().map(decision).collect(),
        }],
    };
    let derivations = Platform::ALL
        .into_iter()
        .map(|platform| DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform,
            packages: vec![DerivationPackage {
                name: "example".to_owned(),
                publication: Some(PackagePublicationMetadata {
                    output_packages: Default::default(),
                    version: "1.0.0".to_owned(),
                    description: "Example package".to_owned(),
                    homepage: None,
                    license_expression: "Apache-2.0".to_owned(),
                    maintainers: vec!["Example Maintainer".to_owned()],
                }),
                source_store_paths: Vec::new(),
                derivation: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example.drv".to_owned(),
                outputs: vec![DerivationOutput {
                    deployment: None,
                    name: "out".to_owned(),
                    derivation: Some(
                        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example.drv".to_owned(),
                    ),
                    output: Some("out".to_owned()),
                    store_path: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-example".to_owned(),
                }],
                deployment: None,
                module_documentation: None,
                qualification: None,
            }],
        })
        .collect::<Vec<_>>();

    assert!(inventory.package_plan(&derivations).is_err());
}
