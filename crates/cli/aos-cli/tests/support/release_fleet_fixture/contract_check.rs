//! Strict Nix-to-Rust schema contract validation for release evaluation outputs.
//!
//! Validates evaluated JSON documents emitted by Nix (`releaseQualification`,
//! `releasePackageInventory`, four-platform `releasePackageDerivations`,
//! `systems.<variant>.config.aos.release`, and `assembly-recipe.json` from
//! `unsignedImageAssembly`) against the compiled production Rust deserializers
//! and cross-document contract validators.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use aos_image_finalizer::capture::validate_assembly_recipe_bytes;
use aos_release_format::artifact_profile::{ArtifactProfile, ReleaseCoordinatorProfile};
use aos_release_format::inventory::{DerivationInventoryV1, PackageInventoryV1};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::qualification::QualificationContract;

struct ArtifactProfileCheck {
    path: PathBuf,
    expected_registry: String,
    expected_hub: String,
}

#[derive(Default)]
struct ValidationInputs {
    qualification: Option<PathBuf>,
    package_inventory: Option<PathBuf>,
    derivation_inventories: Vec<PathBuf>,
    artifact_profiles: Vec<ArtifactProfileCheck>,
    assembly_recipes: Vec<PathBuf>,
}

/// Validates evaluated Nix release outputs against the strict Rust contract types.
///
/// # Errors
///
/// Returns an error if arguments are malformed or any evaluated JSON document
/// fails strict deserialization or cross-contract validation.
pub(super) fn validate_release_contracts(arguments: &[String]) -> Result<()> {
    let inputs = parse_arguments(arguments)?;

    let contract_path = inputs
        .qualification
        .as_deref()
        .context("missing --qualification PATH")?;
    let contract = load_qualification_contract(contract_path)?;

    let inventory_path = inputs
        .package_inventory
        .as_deref()
        .context("missing --package-inventory PATH")?;
    let inventory = load_package_inventory(inventory_path)?;

    ensure!(
        !inputs.derivation_inventories.is_empty(),
        "at least one --derivation-inventory PATH is required"
    );
    let derivations = inputs
        .derivation_inventories
        .iter()
        .map(|path| load_derivation_inventory(path))
        .collect::<Result<Vec<_>>>()?;

    validate_inventory_against_qualification(&contract, &inventory, &derivations)?;

    ensure!(
        !inputs.artifact_profiles.is_empty(),
        "at least one --artifact-profile PATH REGISTRY HUB is required"
    );
    for profile_check in &inputs.artifact_profiles {
        validate_artifact_profile(profile_check)?;
    }

    ensure!(
        !inputs.assembly_recipes.is_empty(),
        "at least one --assembly-recipe PATH is required"
    );
    for recipe_path in &inputs.assembly_recipes {
        validate_assembly_recipe(recipe_path)?;
    }

    Ok(())
}

fn parse_arguments(arguments: &[String]) -> Result<ValidationInputs> {
    let mut inputs = ValidationInputs::default();
    let mut index = 0;

    while index < arguments.len() {
        match arguments[index].as_str() {
            "--qualification" => {
                let path = arguments
                    .get(index + 1)
                    .context("--qualification requires PATH")?;
                ensure!(
                    inputs.qualification.is_none(),
                    "--qualification may only be provided once"
                );
                inputs.qualification = Some(PathBuf::from(path));
                index += 2;
            }
            "--package-inventory" => {
                let path = arguments
                    .get(index + 1)
                    .context("--package-inventory requires PATH")?;
                ensure!(
                    inputs.package_inventory.is_none(),
                    "--package-inventory may only be provided once"
                );
                inputs.package_inventory = Some(PathBuf::from(path));
                index += 2;
            }
            "--derivation-inventory" => {
                let path = arguments
                    .get(index + 1)
                    .context("--derivation-inventory requires PATH")?;
                inputs.derivation_inventories.push(PathBuf::from(path));
                index += 2;
            }
            "--artifact-profile" => {
                let path = arguments
                    .get(index + 1)
                    .context("--artifact-profile requires PATH REGISTRY HUB")?;
                let expected_registry = arguments
                    .get(index + 2)
                    .context("--artifact-profile requires PATH REGISTRY HUB")?;
                let expected_hub = arguments
                    .get(index + 3)
                    .context("--artifact-profile requires PATH REGISTRY HUB")?;
                inputs.artifact_profiles.push(ArtifactProfileCheck {
                    path: PathBuf::from(path),
                    expected_registry: expected_registry.clone(),
                    expected_hub: expected_hub.clone(),
                });
                index += 4;
            }
            "--assembly-recipe" => {
                let path = arguments
                    .get(index + 1)
                    .context("--assembly-recipe requires PATH")?;
                inputs.assembly_recipes.push(PathBuf::from(path));
                index += 2;
            }
            flag => bail!("unknown validate-release-contracts argument: {flag}"),
        }
    }

    Ok(inputs)
}

fn load_qualification_contract(path: &Path) -> Result<QualificationContract> {
    let bytes =
        fs::read(path).with_context(|| format!("reading qualification {}", path.display()))?;
    let contract: QualificationContract = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding qualification contract {}", path.display()))?;
    contract
        .validate()
        .with_context(|| format!("validating qualification contract {}", path.display()))?;
    Ok(contract)
}

fn load_package_inventory(path: &Path) -> Result<PackageInventoryV1> {
    let bytes =
        fs::read(path).with_context(|| format!("reading package inventory {}", path.display()))?;
    let inventory: PackageInventoryV1 = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding package inventory {}", path.display()))?;
    inventory
        .validate()
        .with_context(|| format!("validating package inventory {}", path.display()))?;
    Ok(inventory)
}

fn load_derivation_inventory(path: &Path) -> Result<DerivationInventoryV1> {
    let bytes = fs::read(path)
        .with_context(|| format!("reading derivation inventory {}", path.display()))?;
    let derivations: DerivationInventoryV1 = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding derivation inventory {}", path.display()))?;
    derivations
        .validate()
        .with_context(|| format!("validating derivation inventory {}", path.display()))?;
    Ok(derivations)
}

fn validate_inventory_against_qualification(
    contract: &QualificationContract,
    inventory: &PackageInventoryV1,
    derivations: &[DerivationInventoryV1],
) -> Result<()> {
    let packages = inventory
        .package_plan(derivations)
        .context("building package plan from evaluated Nix inventories")?;

    let inventoried: BTreeSet<&str> = packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    let classified: BTreeSet<&str> = contract
        .package_rules
        .iter()
        .map(|rule| rule.name.as_str())
        .collect();
    ensure!(
        inventoried == classified,
        "package inventory names differ from qualification contract package rules"
    );

    for platform in Platform::LINUX {
        let cells = packages
            .iter()
            .flat_map(|package| &package.platforms)
            .filter(|cell| cell.platform == platform)
            .collect::<Vec<_>>();

        if contract.is_deferred(platform) {
            ensure!(
                cells.iter().all(|cell| match &cell.decision {
                    MatrixCell::Artifact { .. } => false,
                    MatrixCell::NotApplicable { .. } => true,
                    MatrixCell::Blocked { required_work, .. } => {
                        required_work.starts_with("platform-release-deferred/v1: ")
                    }
                }),
                "deferred platform {platform} contains an unexpected unblocked cell"
            );
            ensure!(
                cells
                    .iter()
                    .any(|cell| matches!(cell.decision, MatrixCell::Blocked { .. })),
                "deferred platform {platform} lacks any blocked package cell"
            );
        } else {
            ensure!(
                cells
                    .iter()
                    .any(|cell| matches!(cell.decision, MatrixCell::Artifact { .. })),
                "active Linux platform {platform} produced no planned package artifacts"
            );
            ensure!(
                !cells
                    .iter()
                    .any(|cell| matches!(cell.decision, MatrixCell::Blocked { .. })),
                "active Linux platform {platform} contains a blocked package cell"
            );
        }
    }

    Ok(())
}

fn validate_artifact_profile(check: &ArtifactProfileCheck) -> Result<()> {
    let bytes = fs::read(&check.path)
        .with_context(|| format!("reading artifact profile {}", check.path.display()))?;
    let profile: ArtifactProfile = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding artifact profile {}", check.path.display()))?;
    profile
        .require_release(&check.expected_registry)
        .with_context(|| {
            format!(
                "validating artifact profile {} for registry {}",
                check.path.display(),
                check.expected_registry
            )
        })?;
    profile.require_hub(&check.expected_hub).with_context(|| {
        format!(
            "validating artifact profile {} for Hub {}",
            check.path.display(),
            check.expected_hub
        )
    })?;
    ensure!(
        profile.coordinator == Some(ReleaseCoordinatorProfile { enable: false }),
        "artifact profile {} must keep aos.release.coordinator disabled",
        check.path.display()
    );
    Ok(())
}

fn validate_assembly_recipe(path: &Path) -> Result<()> {
    let bytes =
        fs::read(path).with_context(|| format!("reading assembly recipe {}", path.display()))?;
    validate_assembly_recipe_bytes(&bytes)
        .with_context(|| format!("validating assembly recipe {}", path.display()))
}
