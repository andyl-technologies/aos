//! End-to-end `apm` install, hold, upgrade, rollback, and removal against a static cache.

use std::fs;

use anyhow::{Context, Result};

use crate::cli_harness::{
    StaticHttpServer, configure_fixture_git_identity, git_stdout, nix_toolchain_available,
    prepare_aos_root,
};
use crate::registry_fixture::registry_dir;
use crate::store_cache_fixture::{
    assert_cache_entry_count, executable_store_path_fixture, package_toml_with_name,
    package_toml_with_versions, profile_bin_path, run_aos_package_json_with_env,
    run_apr_with_aos_root, run_profile_tool,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_cache_generate_cli_supports_apm_install_upgrade_and_execution() -> Result<()> {
    if !nix_toolchain_available("apm install static-cache e2e") {
        return Ok(());
    }

    let tmp = tempfile::TempDir::new()?;
    let producer_aos_root = tmp.path().join("producer-aos-root");
    let consumer_aos_root = tmp.path().join("consumer-aos-root");
    prepare_aos_root(&producer_aos_root)?;
    prepare_aos_root(&consumer_aos_root)?;
    let Some(fixture_v1) = executable_store_path_fixture(tmp.path(), &producer_aos_root, "1.0.0")?
    else {
        eprintln!("skipping apm install static-cache e2e: nix-store could not add v1 fixture");
        return Ok(());
    };

    let maintainer_home = tmp.path().join("maintainer-home");
    let consumer_home = tmp.path().join("consumer-home");
    let profile_root = tmp.path().join("profiles");
    let registry_name = "cli-install-cache";
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &["create", registry_name],
    )?;
    let registry_dir = registry_dir(&maintainer_home, registry_name);
    configure_fixture_git_identity(&registry_dir)?;
    fs::create_dir_all(registry_dir.join("packages/f"))?;
    fs::write(
        registry_dir.join("packages/f/fixture-tool.toml"),
        package_toml_with_name("fixture-tool", "1.0.0", &fixture_v1.tool_store_path),
    )?;
    git_stdout(
        &registry_dir,
        &["add", "packages/f/fixture-tool.toml"],
        "staging fixture package",
    )?;
    git_stdout(
        &registry_dir,
        &["commit", "-m", "publish fixture package"],
        "committing fixture package",
    )?;

    let cache_output = tmp.path().join("cache-output");
    let cache_server = StaticHttpServer::spawn(cache_output.clone()).await?;
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "cache",
            "generate",
            "--registry",
            registry_name,
            "--output",
            cache_output.to_str().context("cache output path utf-8")?,
            "--cache-url",
            &cache_server.base_url(),
            "--priority",
            "37",
        ],
    )?;
    assert_cache_entry_count(&cache_output, 2)?;

    let release_key = maintainer_home.join(".config/apm/keys/cli-install-cache-release.key");
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &["keys", "generate", "release", "--registry", registry_name],
    )?;
    let upload_dir = tmp.path().join("origin-upload");
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "release",
            "1.0.0",
            "--registry",
            registry_name,
            "--key",
            release_key.to_str().context("release key path utf-8")?,
            "--cache-url",
            &cache_server.base_url(),
            "--upload-url",
            &format!("file://{}", upload_dir.display()),
        ],
    )?;

    let origin_server = StaticHttpServer::spawn(upload_dir.clone()).await?;
    let added = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &[
            "--json",
            "registry",
            "add",
            &origin_server.base_url(),
            "--no-verify",
            "--name",
            registry_name,
            "--branch",
            "stable",
        ],
        "registry add",
    )?;
    assert_eq!(added["action"], "registry_add");
    assert_eq!(added["synced"], true, "{added}");
    assert_eq!(added["packages"], 1, "{added}");

    let installed = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &[
            "--json",
            "--yes",
            "install",
            "fixture-tool",
            "--registry",
            registry_name,
        ],
        "install",
    )?;
    assert_eq!(installed["action"], "install");
    assert_eq!(installed["status"], "installed", "{installed}");
    assert_eq!(installed["downloads"]["downloaded"], 2, "{installed}");
    assert_eq!(installed["downloads"]["imported"], 2, "{installed}");

    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 1.0.0\nfixture-tool 1.0.0\n"
    );

    let listed = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "list", "--installed", "--registry", registry_name],
        "list installed",
    )?;
    let entries = listed
        .as_array()
        .context("installed package list should be an array")?;
    assert_eq!(entries.len(), 1, "{listed}");
    assert_eq!(entries[0]["name"], "fixture-tool");
    assert_eq!(entries[0]["version"], "1.0.0");
    assert!(
        entries[0]["status"]
            .as_str()
            .is_some_and(|status| status.contains("installed")),
        "{listed}",
    );

    let Some(fixture_v2) = executable_store_path_fixture(tmp.path(), &producer_aos_root, "2.0.0")?
    else {
        eprintln!("skipping apm install static-cache e2e: nix-store could not add v2 fixture");
        return Ok(());
    };
    fs::write(
        registry_dir.join("packages/f/fixture-tool.toml"),
        package_toml_with_versions(
            "fixture-tool",
            &[
                ("1.0.0", fixture_v1.tool_store_path.as_str()),
                ("2.0.0", fixture_v2.tool_store_path.as_str()),
            ],
        ),
    )?;
    git_stdout(
        &registry_dir,
        &["add", "packages/f/fixture-tool.toml"],
        "staging upgraded fixture package",
    )?;
    git_stdout(
        &registry_dir,
        &["commit", "-m", "publish upgraded fixture package"],
        "committing upgraded fixture package",
    )?;
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "cache",
            "generate",
            "--registry",
            registry_name,
            "--output",
            cache_output.to_str().context("cache output path utf-8")?,
            "--cache-url",
            &cache_server.base_url(),
            "--priority",
            "37",
        ],
    )?;
    run_apr_with_aos_root(
        &maintainer_home,
        &producer_aos_root,
        &[
            "release",
            "2.0.0",
            "--registry",
            registry_name,
            "--key",
            release_key.to_str().context("release key path utf-8")?,
            "--cache-url",
            &cache_server.base_url(),
            "--upload-url",
            &format!("file://{}", upload_dir.display()),
        ],
    )?;

    let updated = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "update", "--registry", registry_name],
        "update upgraded origin",
    )?;
    assert_eq!(updated["action"], "update");
    assert_eq!(updated["registry"], registry_name);
    assert_eq!(updated["updated"], 1, "{updated}");

    let held = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "hold", "fixture-tool"],
        "hold before upgrade",
    )?;
    assert_eq!(held["action"], "hold");
    assert_eq!(held["status"], "held", "{held}");
    assert_eq!(held["package"], "fixture-tool");
    assert_eq!(held["version"], "1.0.0");
    assert_eq!(held["held"], true);

    let held_back = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "--yes", "upgrade", "fixture-tool"],
        "upgrade while held",
    )?;
    assert_eq!(held_back["action"], "upgrade");
    assert_eq!(held_back["status"], "held_back", "{held_back}");
    assert_eq!(held_back["upgraded"], 0, "{held_back}");
    assert_eq!(held_back["downloads"]["downloaded"], 0, "{held_back}");
    assert_eq!(held_back["downloads"]["imported"], 0, "{held_back}");
    assert_eq!(held_back["held_back"][0]["name"], "fixture-tool");
    assert_eq!(held_back["held_back"][0]["old_version"], "1.0.0");
    assert_eq!(held_back["held_back"][0]["new_version"], "2.0.0");
    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 1.0.0\nfixture-tool 1.0.0\n"
    );

    let unheld = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "unhold", "fixture-tool"],
        "unhold before upgrade",
    )?;
    assert_eq!(unheld["action"], "unhold");
    assert_eq!(unheld["status"], "unheld", "{unheld}");
    assert_eq!(unheld["package"], "fixture-tool");
    assert_eq!(unheld["version"], "1.0.0");
    assert_eq!(unheld["held"], false);

    let upgraded = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "--yes", "upgrade", "fixture-tool"],
        "upgrade",
    )?;
    assert_eq!(upgraded["action"], "upgrade");
    assert_eq!(upgraded["status"], "upgraded", "{upgraded}");
    assert_eq!(upgraded["upgraded"], 1, "{upgraded}");
    assert_eq!(upgraded["downloads"]["downloaded"], 2, "{upgraded}");
    assert_eq!(upgraded["downloads"]["imported"], 2, "{upgraded}");
    assert_eq!(upgraded["upgrades"][0]["name"], "fixture-tool");
    assert_eq!(upgraded["upgrades"][0]["old_version"], "1.0.0");
    assert_eq!(upgraded["upgrades"][0]["new_version"], "2.0.0");
    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 2.0.0\nfixture-tool 2.0.0\n"
    );

    let listed = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "list", "--installed", "--registry", registry_name],
        "list installed after upgrade",
    )?;
    let entries = listed
        .as_array()
        .context("upgraded package list JSON should be an array")?;
    assert_eq!(entries.len(), 1, "{listed}");
    assert_eq!(entries[0]["name"], "fixture-tool");
    assert_eq!(entries[0]["version"], "2.0.0");
    assert!(
        entries[0]["status"]
            .as_str()
            .is_some_and(|status| status.contains("installed")),
        "{listed}",
    );

    let planned_rollback = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "--dry-run", "rollback", "--generation", "1"],
        "rollback dry-run after real cache upgrade",
    )?;
    assert_eq!(planned_rollback["action"], "rollback");
    assert_eq!(planned_rollback["status"], "planned", "{planned_rollback}");
    assert_eq!(planned_rollback["from_generation"], 2, "{planned_rollback}");
    assert_eq!(planned_rollback["to_generation"], 1, "{planned_rollback}");
    assert_eq!(
        planned_rollback["restored"][0]["package"]["name"],
        "fixture-tool"
    );
    assert_eq!(
        planned_rollback["restored"][0]["package"]["version"],
        "1.0.0"
    );
    assert_eq!(
        planned_rollback["removed"][0]["package"]["name"],
        "fixture-tool"
    );
    assert_eq!(
        planned_rollback["removed"][0]["package"]["version"],
        "2.0.0"
    );
    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 2.0.0\nfixture-tool 2.0.0\n"
    );

    let rolled_back = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "rollback", "--generation", "1"],
        "rollback after real cache upgrade",
    )?;
    assert_eq!(rolled_back["action"], "rollback");
    assert_eq!(rolled_back["status"], "rolled_back", "{rolled_back}");
    assert_eq!(rolled_back["generation"], 1, "{rolled_back}");
    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 1.0.0\nfixture-tool 1.0.0\n"
    );

    let removed = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "--yes", "remove", "fixture-tool"],
        "remove after real cache rollback",
    )?;
    assert_eq!(removed["action"], "remove");
    assert_eq!(removed["status"], "removed", "{removed}");
    assert_eq!(removed["removed"], 1, "{removed}");
    assert_eq!(removed["packages"][0]["name"], "fixture-tool");
    assert!(
        !profile_bin_path(&profile_root, "fixture-tool").exists(),
        "remove should delete fixture-tool from the active profile",
    );

    let restored_upgrade = run_aos_package_json_with_env(
        &consumer_home,
        &consumer_aos_root,
        &profile_root,
        &["--json", "rollback"],
        "rollback after real cache remove",
    )?;
    assert_eq!(restored_upgrade["action"], "rollback");
    assert_eq!(
        restored_upgrade["status"], "rolled_back",
        "{restored_upgrade}"
    );
    assert_eq!(restored_upgrade["generation"], 2, "{restored_upgrade}");
    assert_eq!(
        run_profile_tool(&profile_root, "fixture-tool")?,
        "fixture-helper 2.0.0\nfixture-tool 2.0.0\n"
    );

    Ok(())
}
