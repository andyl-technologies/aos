//! End-to-end Nix-to-Rust regression tests for `aos.provisioning` evaluation.
//!
//! Evaluates the actual `pkgs/system/_aos-storage-provisioning-provider/configuration.nix`
//! module with the repository `lib` and feeds the resulting JSON through the
//! same decoder and canonicalizer used by `aos-provisioning-configuration-evaluator`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use aos_package_manager::config_eval::provisioning_evaluator_provider::decode_provisioning_projection;
use aos_storage_layout::{
    CanonicalProvisioningSource, SwapSpec, canonicalize_provisioning_plan,
    validate_provisioning_plan,
};
use serde_json::Value;

const MARKER_UUID: &str = "01234567-89ab-4def-8123-456789abcdef";

fn repository_root() -> Result<&'static Path> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|directory| {
            directory.join("lib/default.nix").is_file()
                && directory
                    .join("pkgs/system/_aos-storage-provisioning-provider/configuration.nix")
                    .is_file()
        })
        .context("aos-package-manager has no enclosing AOS source tree")
}

fn locate_nix_instantiate() -> Result<PathBuf> {
    if let Some(nix_store) = std::env::var_os("AOS_NIX_STORE") {
        let candidate = Path::new(&nix_store)
            .parent()
            .context("AOS_NIX_STORE has no parent directory")?
            .join("nix-instantiate");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path_var) {
            let candidate = directory.join("nix-instantiate");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    anyhow::bail!("nix-instantiate executable not found beside AOS_NIX_STORE or in PATH")
}

fn evaluate_real_provisioning_projection(extra_module: &str) -> Result<Value> {
    let root = repository_root()?;
    let nix_instantiate = locate_nix_instantiate()?;
    let scratch = tempfile::tempdir().context("creating scratch dir for Nix evaluation")?;
    let store_root = scratch.path().join("store");
    let cache_dir = scratch.path().join("xdg-cache");
    let home_dir = scratch.path().join("home");
    fs::create_dir_all(store_root.join("nix/store"))?;
    fs::create_dir_all(&cache_dir)?;
    fs::create_dir_all(&home_dir)?;

    let expression = format!(
        r#"
let
  lib = import {root}/lib {{ system = "x86_64-linux"; }};
  evaluated = lib.evalModules {{
    inherit lib;
    modules = [
      {root}/pkgs/system/_aos-storage-provisioning-provider/configuration.nix
      ({extra_module})
    ];
  }};
  provisioning = evaluated.config.aos.provisioning;
in {{
  inherit (provisioning) storage install;
}}
"#,
        root = root.display(),
    );

    let output = Command::new(&nix_instantiate)
        .args(["--eval", "--strict", "--json"])
        .arg("--store")
        .arg(format!("local?root={}", store_root.display()))
        .args(["--option", "substituters", ""])
        .args(["-E", &expression])
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("HOME", &home_dir)
        .env_remove("NIX_REMOTE")
        .env_remove("NIX_STORE_DIR")
        .env_remove("NIX_STATE_DIR")
        .env_remove("NIX_LOG_DIR")
        .output()
        .context("running nix-instantiate on storage provisioning configuration")?;

    ensure!(
        output.status.success(),
        "nix-instantiate failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    serde_json::from_slice(&output.stdout)
        .context("decoding evaluated aos.provisioning JSON from Nix")
}

#[test]
fn real_provisioning_configuration_deserializes_with_swap_enabled_by_default() -> Result<()> {
    let projection = evaluate_real_provisioning_projection("{}")?;
    let (plan, install_plan) = decode_provisioning_projection(&projection)?;

    assert_eq!(plan.storage.swap, Some(SwapSpec { enable: true }));
    assert!(plan.storage.partitions.contains_key("swap"));
    assert!(plan.storage.partitions.contains_key("var"));
    assert_eq!(install_plan.target_device, None);

    for measured_boot in [false, true] {
        validate_provisioning_plan(&plan, measured_boot)?;
        let canonical = canonicalize_provisioning_plan(
            plan.clone(),
            CanonicalProvisioningSource::Fallback,
            measured_boot,
            MARKER_UUID,
        )?;
        assert!(canonical.partitions.contains_key("swap"));
        assert!(canonical.partitions.contains_key("var"));

        let canonical_json = serde_json::to_value(&canonical)?;
        assert!(canonical_json.get("swap").is_none());
    }

    Ok(())
}

#[test]
fn real_provisioning_configuration_deserializes_and_validates_with_swap_disabled() -> Result<()> {
    let projection =
        evaluate_real_provisioning_projection("{ aos.provisioning.storage.swap.enable = false; }")?;
    let (plan, install_plan) = decode_provisioning_projection(&projection)?;

    assert_eq!(plan.storage.swap, Some(SwapSpec { enable: false }));
    assert!(!plan.storage.partitions.contains_key("swap"));
    assert!(plan.storage.partitions.contains_key("var"));
    assert_eq!(install_plan.target_device, None);

    for measured_boot in [false, true] {
        validate_provisioning_plan(&plan, measured_boot)?;
        let canonical = canonicalize_provisioning_plan(
            plan.clone(),
            CanonicalProvisioningSource::Operator,
            measured_boot,
            MARKER_UUID,
        )?;
        assert!(!canonical.partitions.contains_key("swap"));
        assert!(canonical.partitions.contains_key("var"));

        let canonical_json = serde_json::to_value(&canonical)?;
        assert!(canonical_json.get("swap").is_none());
    }

    Ok(())
}
