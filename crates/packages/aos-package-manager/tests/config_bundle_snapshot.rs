//! End-to-end snapshotting tests for materialized `aos.config-bundle/v1` trees.
//!
//! Runs against an isolated local-root Nix store in a subprocess so
//! `AOS_NIX_STORE` and `AOS_NIX_EVAL_STORE` overrides stay scoped to the test.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aos_package_manager::config_eval::provisioning_sources::materialize_authorized_host_source;
use aos_package_manager::runtime_modules;
use aos_platform_metadata::bundle::{BUNDLE_SCHEMA, ConfigBundle};

const CHILD_STORE_ROOT_ENV: &str = "AOS_TEST_BUNDLE_SNAPSHOT_STORE_ROOT";

fn locate_nix_store() -> PathBuf {
    if let Some(configured) = std::env::var_os("AOS_NIX_STORE") {
        return PathBuf::from(configured);
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path_var) {
            let candidate = directory.join("nix-store");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    panic!("nix-store executable not found in AOS_NIX_STORE or PATH");
}

fn store_object_on_disk(store_root: &Path, store_path: &Path) -> PathBuf {
    let relative = store_path
        .strip_prefix("/")
        .expect("Nix store path must be absolute");
    store_root.join(relative)
}

#[test]
fn config_bundle_snapshots_into_isolated_nix_store() {
    let nix_store = locate_nix_store();
    let scratch = tempfile::tempdir().expect("creating test scratch dir");
    let store_root = scratch.path().join("store");
    fs::create_dir_all(store_root.join("nix/store")).expect("creating local nix store dir");

    let store_uri = format!("local?root={}", store_root.display());
    let init = Command::new(&nix_store)
        .args(["--store", &store_uri, "--init"])
        .env_remove("NIX_REMOTE")
        .env_remove("NIX_STORE_DIR")
        .env_remove("NIX_STATE_DIR")
        .env_remove("NIX_LOG_DIR")
        .output()
        .expect("initializing isolated local nix store");
    assert!(
        init.status.success(),
        "nix-store --init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let current = std::env::current_exe().expect("locating test executable");
    let output = Command::new(current)
        .args([
            "--ignored",
            "--exact",
            "run_config_bundle_snapshots_in_isolated_store",
            "--nocapture",
        ])
        .env("AOS_NIX_STORE", &nix_store)
        .env("AOS_NIX_EVAL_STORE", &store_uri)
        .env(CHILD_STORE_ROOT_ENV, &store_root)
        .output()
        .expect("running isolated snapshot child test");
    assert!(
        output.status.success(),
        "child snapshot test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "invoked by config_bundle_snapshots_into_isolated_nix_store with an isolated local store"]
fn run_config_bundle_snapshots_in_isolated_store() {
    let store_root = PathBuf::from(
        std::env::var_os(CHILD_STORE_ROOT_ENV)
            .expect("isolated store root env var must be set by parent test"),
    );
    let scratch = tempfile::tempdir().expect("creating snapshot scratch dir");

    // 1. Single-file config bundle.
    let single_payload =
        r#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"host.nix":"e30K"}}"#;
    let single_worktree = scratch.path().join("single");
    fs::create_dir(&single_worktree).expect("creating single-file worktree");
    materialize_authorized_host_source(single_payload, &single_worktree)
        .expect("materializing single-file bundle");

    let single_snapshot = runtime_modules::snapshot(&single_worktree, scratch.path(), false)
        .expect("snapshotting single-file config bundle");
    assert_eq!(
        single_snapshot.entrypoints,
        vec![single_snapshot.store_path.join("host.nix")]
    );
    let single_realized = store_object_on_disk(&store_root, &single_snapshot.store_path);
    assert_eq!(
        fs::read_to_string(single_realized.join("config-bundle.json"))
            .expect("reading retained single config-bundle.json"),
        single_payload
    );
    assert_eq!(
        fs::read_to_string(single_realized.join("source/host.nix"))
            .expect("reading retained single source/host.nix"),
        "{}\n"
    );

    // 2. Multi-file config bundle with helper .nix and non-.nix data files.
    let entry_nix = "{ imports = [ ./lib/helper.nix ]; data = builtins.fromJSON (builtins.readFile ./data/settings.json); }\n";
    let helper_nix = "{ aos.host.hostname = \"bundle-node\"; }\n";
    let settings_json = "{\"tier\":\"edge\"}\n";
    let settings_toml = "enabled = true\n";
    let multi_bundle = ConfigBundle {
        schema: BUNDLE_SCHEMA.to_owned(),
        entrypoint: "entry.nix".to_owned(),
        files: BTreeMap::from([
            (
                "entry.nix".to_owned(),
                aos_core::encoding::encode_base64(entry_nix.as_bytes()),
            ),
            (
                "lib/helper.nix".to_owned(),
                aos_core::encoding::encode_base64(helper_nix.as_bytes()),
            ),
            (
                "data/settings.json".to_owned(),
                aos_core::encoding::encode_base64(settings_json.as_bytes()),
            ),
            (
                "data/settings.toml".to_owned(),
                aos_core::encoding::encode_base64(settings_toml.as_bytes()),
            ),
        ]),
    };
    let multi_payload = serde_json::to_string(&multi_bundle).expect("encoding multi-file bundle");
    let multi_worktree = scratch.path().join("multi");
    fs::create_dir(&multi_worktree).expect("creating multi-file worktree");
    materialize_authorized_host_source(&multi_payload, &multi_worktree)
        .expect("materializing multi-file bundle");

    let multi_snapshot = runtime_modules::snapshot(&multi_worktree, scratch.path(), false)
        .expect("snapshotting multi-file config bundle");
    assert_eq!(
        multi_snapshot.entrypoints,
        vec![multi_snapshot.store_path.join("host.nix")]
    );
    let multi_realized = store_object_on_disk(&store_root, &multi_snapshot.store_path);
    assert_eq!(
        fs::read_to_string(multi_realized.join("config-bundle.json"))
            .expect("reading retained multi config-bundle.json"),
        multi_payload
    );
    assert_eq!(
        fs::read_to_string(multi_realized.join("host.nix"))
            .expect("reading retained multi host.nix"),
        multi_bundle.host_module(multi_payload.as_bytes())
    );
    assert_eq!(
        fs::read_to_string(multi_realized.join("source/entry.nix"))
            .expect("reading retained source/entry.nix"),
        entry_nix
    );
    assert_eq!(
        fs::read_to_string(multi_realized.join("source/lib/helper.nix"))
            .expect("reading retained source/lib/helper.nix"),
        helper_nix
    );
    assert_eq!(
        fs::read_to_string(multi_realized.join("source/data/settings.json"))
            .expect("reading retained source/data/settings.json"),
        settings_json
    );
    assert_eq!(
        fs::read_to_string(multi_realized.join("source/data/settings.toml"))
            .expect("reading retained source/data/settings.toml"),
        settings_toml
    );

    // 3. Regular non-bundle trees still reject non-Nix files at snapshot time.
    let regular_worktree = scratch.path().join("regular-non-nix");
    fs::create_dir(&regular_worktree).expect("creating non-bundle worktree");
    fs::write(regular_worktree.join("host.nix"), b"{}\n").expect("writing host.nix");
    fs::write(regular_worktree.join("notes.json"), b"{}\n").expect("writing non-nix file");
    let regular_error = runtime_modules::snapshot(&regular_worktree, scratch.path(), false)
        .expect_err("non-bundle worktree must reject non-Nix files");
    assert!(
        regular_error.to_string().contains("non-Nix"),
        "unexpected error: {regular_error:#}"
    );

    // 4. Tampered bundle source fails closed at snapshot time.
    let tampered_worktree = scratch.path().join("tampered-bundle");
    fs::create_dir(&tampered_worktree).expect("creating tampered bundle worktree");
    materialize_authorized_host_source(&multi_payload, &tampered_worktree)
        .expect("materializing bundle to tamper");
    fs::write(
        tampered_worktree.join("source/data/settings.json"),
        b"{\"tampered\":true}\n",
    )
    .expect("tampering with source file");
    assert!(runtime_modules::snapshot(&tampered_worktree, scratch.path(), false).is_err());
}
