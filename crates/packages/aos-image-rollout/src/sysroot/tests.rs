//! Unit tests for sysroot image-generation identity validation and transition defaults.

use std::path::{Path, PathBuf};

use anyhow::Result;
use aos_package_manager::types::{BootProviderState, ImageGeneration, ImageGenerationState};
use tempfile::TempDir;

use super::*;

fn boot_provider_state() -> BootProviderState {
    BootProviderState {
        schema: "aos.test.boot-generation-state/v1".into(),
        evidence: serde_json::json!({"provider-identity": "test-entry-1"}),
    }
}

fn running_identity_fixture() -> (TempDir, PathBuf, PathBuf, PathBuf) {
    let temp = TempDir::new().unwrap();
    let image_profile = temp.path().join("image");
    let immutable_root = temp.path().join("sysroot");
    let logical_toplevel = PathBuf::from(format!("/nix/store/{}-running-toplevel", "0".repeat(32)));
    let toplevel = immutable_root.join(logical_toplevel.strip_prefix("/").unwrap());
    let toplevel_link = immutable_root.join("usr/lib/aos/toplevel");
    std::fs::create_dir_all(toplevel_link.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&image_profile).unwrap();
    std::fs::create_dir_all(toplevel.join("meta")).unwrap();
    let image = ImageGeneration {
        number: 1,
        boot_artifact_contract: format!("/nix/store/{}-boot-contract", "3".repeat(32)),
        boot_provider_state: boot_provider_state(),
        toplevel: logical_toplevel.to_string_lossy().into_owned(),
        package_name: "server".into(),
        version: "1".into(),
        state_version: "1".into(),
        native_executor_ref: format!("/nix/store/{}-executor", "4".repeat(32)),
        registry: "test".into(),
        kernel_path: None,
        module_library: aos_package_manager::types::ModuleLibraryIdentity {
            store_path: format!("/nix/store/{}-library", "1".repeat(32)),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 1,
        },
        evaluation_descriptor: format!("/nix/store/{}-evaluation/evaluation.json", "2".repeat(32)),
        created_at: "2026-08-04T00:00:00Z".into(),
    };
    for (name, value) in [
        (
            "module-library.json",
            serde_json::to_string(&image.module_library).unwrap(),
        ),
        ("evaluation-descriptor", image.evaluation_descriptor.clone()),
        ("package-name", image.package_name.clone()),
        ("version", image.version.clone()),
        ("state-version", image.state_version.clone()),
        ("native-executor-ref", image.native_executor_ref.clone()),
    ] {
        std::fs::write(toplevel.join("meta").join(name), value).unwrap();
    }
    std::os::unix::fs::symlink(&logical_toplevel, &toplevel_link).unwrap();
    let state = ImageGenerationState {
        schema: "aos.image-generation-state/v1".into(),
        running: 1,
        pending: Some(1),
        boot_provider_state: boot_provider_state(),
        active_rollout: None,
        last_rollout: None,
        generations: vec![image],
    };
    std::fs::write(
        image_profile.join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    (temp, image_profile, immutable_root, toplevel_link)
}

fn load_running_image_generation_fixture(
    image_profile: &Path,
    immutable_root: &Path,
    toplevel_link: &Path,
) -> Result<ImageGeneration> {
    load_running_image_generation_from(image_profile, toplevel_link, immutable_root)
}

#[test]
fn running_image_reads_native_identity_under_mounted_root() {
    let (_temp, profile, root, link) = running_identity_fixture();

    let image = load_running_image_generation_fixture(&profile, &root, &link).unwrap();

    assert_eq!(image.package_name, "server");
    assert_eq!(image.module_library.nar_size, 1);
    assert!(image.evaluation_descriptor.ends_with("/evaluation.json"));
}

#[test]
fn running_image_rejects_metadata_symlink_escape() {
    let (temp, profile, root, link) = running_identity_fixture();
    let logical = std::fs::read_link(&link).unwrap();
    let toplevel = root.join(logical.strip_prefix("/").unwrap());
    let outside = temp.path().join("outside-version");
    std::fs::write(&outside, "1").unwrap();
    std::fs::remove_file(toplevel.join("meta/version")).unwrap();
    std::os::unix::fs::symlink(&outside, toplevel.join("meta/version")).unwrap();

    assert!(load_running_image_generation_fixture(&profile, &root, &link).is_err());
}

#[test]
fn running_image_rejects_metadata_parent_symlink_escape() {
    let (temp, profile, root, link) = running_identity_fixture();
    let logical = std::fs::read_link(&link).unwrap();
    let toplevel = root.join(logical.strip_prefix("/").unwrap());
    let outside = temp.path().join("outside-meta");
    std::fs::rename(toplevel.join("meta"), &outside).unwrap();
    std::os::unix::fs::symlink(&outside, toplevel.join("meta")).unwrap();

    assert!(load_running_image_generation_fixture(&profile, &root, &link).is_err());
}

#[test]
fn running_image_rejects_tampered_var_index_metadata() {
    let (_tmp, image_profile, immutable_root, toplevel_link) = running_identity_fixture();
    let loaded =
        load_running_image_generation_fixture(&image_profile, &immutable_root, &toplevel_link)
            .unwrap();
    assert_eq!(loaded.module_library.nar_size, 1);

    let state_path = image_profile.join("state.json");
    let mut state: ImageGenerationState =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    state.generations[0].package_name = "attacker".into();
    std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let error =
        load_running_image_generation_fixture(&image_profile, &immutable_root, &toplevel_link)
            .unwrap_err();
    assert!(error.to_string().contains("immutable toplevel metadata"));
}

#[test]
fn system_transition_mode_default() {
    let mode = SystemTransitionMode::default();
    assert_eq!(mode, SystemTransitionMode::Advisory);
}
