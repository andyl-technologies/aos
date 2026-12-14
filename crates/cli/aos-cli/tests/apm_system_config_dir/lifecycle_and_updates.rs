//! Registry update, error guidance, system-scope add, and consumer lifecycle tests.

use std::fs;

use anyhow::{Context, Result};
use serde_json::Value;

use super::cli_harness::{git_stdout, git_supports_sha256};
use super::harness::{
    aos_root, git_ok, run_aos_package, run_aos_package_json, run_aos_package_output,
};

#[test]
fn read_only_system_registry_update_persists_state_in_user_override() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");
    let registry = tmp.path().join("readonly-update-registry");
    if !git_supports_sha256(tmp.path())? {
        eprintln!(
            "skipping redirected system update e2e: git cannot initialize a sha256 repository"
        );
        return Ok(());
    }

    fs::create_dir_all(registry.join("packages/h"))?;
    git_ok(
        &registry,
        &["init", "--object-format=sha256", "--initial-branch=main"],
        "initializing registry",
    )?;
    git_ok(
        &registry,
        &["config", "user.name", "Registry Test"],
        "configuring git user",
    )?;
    git_ok(
        &registry,
        &["config", "user.email", "registry@example.com"],
        "configuring git email",
    )?;
    git_ok(
        &registry,
        &["config", "commit.gpgsign", "false"],
        "disabling fixture commit signing",
    )?;
    fs::write(
        registry.join("registry.toml"),
        "[registry]\nname = \"readonly-update\"\n",
    )?;
    fs::write(
        registry.join("packages/h/hello.toml"),
        r#"[package]
name = "hello"
description = "fixture"
license = "MIT"
maintainer = "registry@example.com"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/00000000000000000000000000000000-hello-1.0.0"
nar_hash = "sha256:placeholder"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#,
    )?;
    git_ok(&registry, &["add", "."], "staging registry")?;
    git_ok(
        &registry,
        &["commit", "-m", "release hello"],
        "committing registry",
    )?;
    let head = git_stdout(&registry, &["rev-parse", "HEAD"], "reading registry HEAD")?;

    let system_config = system_dir.join("registries.d/readonly-update.toml");
    let user_config = home.join(".config/apm/registries.d/readonly-update.toml");
    fs::create_dir_all(system_config.parent().context("system config parent")?)?;
    fs::write(
        &system_config,
        format!(
            // Implicit tracking selects a signed channel release, so this
            // unsigned fixture follows its branch explicitly.
            "[registry]\nname = \"readonly-update\"\nurl = \"file://{}\"\nbranch = \"main\"\npriority = 500\n\n[registry.signing]\nrequired = false\n",
            registry.display()
        ),
    )?;
    let mut perms = fs::metadata(&system_config)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&system_config, perms)?;

    let updated = run_aos_package_json(
        &home,
        &system_dir,
        &["--json", "update", "--registry", "readonly-update"],
        "update",
    )?;
    assert_eq!(updated["action"], "update");
    assert_eq!(updated["updated"], 1);
    let registries = updated["registries"]
        .as_array()
        .context("update JSON should contain registries array")?;
    assert_eq!(registries.len(), 1, "{updated}");
    assert_eq!(registries[0]["registry"], "readonly-update");
    assert_eq!(registries[0]["status"], "updated");
    assert_eq!(registries[0]["commit"], head);
    assert_eq!(registries[0]["packages"], 1);

    let user = fs::read_to_string(&user_config)?;
    assert!(
        user.contains("[registry.state]"),
        "update should create a user overlay with sync state:\n{user}"
    );
    assert!(
        user.contains(&format!("last_commit = \"{head}\"")),
        "user overlay should persist the synced commit:\n{user}"
    );
    // The overlay is a minimal [registry.state] delta: url/signing keep
    // inheriting from the seed rather than being copied.
    assert!(
        !user.contains("url ="),
        "state overlay should not copy the seed url:\n{user}"
    );
    let system = fs::read_to_string(&system_config)?;
    assert!(
        !system.contains("[registry.state]"),
        "read-only system config should stay untouched by user update:\n{system}"
    );

    Ok(())
}

#[test]
fn all_registry_update_fails_after_attempting_invalid_registries() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");
    let registries_dir = system_dir.join("registries.d");
    fs::create_dir_all(&registries_dir)?;

    for name in ["first", "second"] {
        fs::write(
            registries_dir.join(format!("{name}.toml")),
            format!(
                "[registry]\nname = \"{name}\"\nurl = \"https://registry.invalid/{name}\"\nbranch = \"main\"\nchannel = \"stable\"\n"
            ),
        )?;
    }

    let output = run_aos_package_output(&home, &system_dir, &["--progress", "off", "update"])?;
    assert!(
        !output.status.success(),
        "an unfiltered update must fail when every registry refresh fails"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Registry 'first': invalid tracking config"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Registry 'second': invalid tracking config"),
        "{stderr}"
    );
    assert!(
        stderr.contains("failed to update 2 registry(s): first, second"),
        "{stderr}"
    );

    let json_output = run_aos_package_output(
        &home,
        &system_dir,
        &["--json", "--progress", "off", "update"],
    )?;
    assert!(!json_output.status.success());
    let documents = String::from_utf8(json_output.stdout)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(
        documents.len(),
        1,
        "failed JSON updates must emit one document"
    );
    assert_eq!(
        documents[0]["error"],
        "registry error: failed to update 2 registry(s): first, second"
    );

    Ok(())
}

#[test]
fn registry_update_reports_missing_trust_guidance_without_writing_state() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");
    let registries_dir = system_dir.join("registries.d");
    fs::create_dir_all(&registries_dir)?;
    let seed = registries_dir.join("untrusted.toml");
    let definition =
        "[registry]\nname = \"untrusted\"\nurl = \"https://registry.invalid/untrusted\"\n";
    fs::write(&seed, definition)?;

    for args in [
        vec![
            "--quiet",
            "--progress",
            "off",
            "update",
            "--registry",
            "untrusted",
        ],
        vec![
            "--json",
            "--progress",
            "off",
            "update",
            "--registry",
            "untrusted",
        ],
    ] {
        let output = run_aos_package_output(&home, &system_dir, &args)?;
        assert!(
            !output.status.success(),
            "unsigned metadata must fail closed"
        );
        let message = if args[0] == "--json" {
            assert!(
                output.stderr.is_empty(),
                "JSON failures must keep stderr clean"
            );
            let value: Value = serde_json::from_slice(&output.stdout)?;
            value["error"]
                .as_str()
                .context("JSON failure has no error message")?
                .to_owned()
        } else {
            String::from_utf8(output.stderr)?
        };

        assert!(
            message.contains("requires signed metadata but no trusted key is available"),
            "{message}"
        );
        assert!(
            message.contains("apr trust pin untrusted <untrusted:Ed25519:base64key>"),
            "{message}"
        );
        assert_eq!(fs::read_to_string(&seed)?, definition);
        assert!(
            !home
                .join(".config/apm/registries.d/untrusted.toml")
                .exists(),
            "untrusted metadata must not create a user state overlay"
        );
        assert!(
            !home.join(".config/apm/trusted-keys.d").exists(),
            "untrusted metadata must not create user trusted-keys.d"
        );
        assert!(
            !home.join(".cache").exists(),
            "untrusted metadata must not create a user cache directory"
        );
        let user_registries_dir = home.join(".config/apm/registries.d");
        if user_registries_dir.exists() {
            let entries = fs::read_dir(&user_registries_dir)?
                .map(|entry| entry.map(|item| item.file_name()))
                .collect::<std::io::Result<Vec<_>>>()?;
            assert_eq!(
                entries,
                vec![std::ffi::OsString::from("untrusted.toml.lock")],
                "only the advisory lock file may exist under user registries.d"
            );
            assert_eq!(
                fs::metadata(user_registries_dir.join("untrusted.toml.lock"))?.len(),
                0,
                "advisory lock file must remain empty"
            );
        }
    }
    Ok(())
}

#[test]
fn system_config_dir_override_supports_apm_system_registry_add() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");
    let origin = tmp.path().join("origin.git");
    fs::create_dir_all(&origin)?;

    let url = format!("file://{}", origin.display());
    // A system-scope add is a self-sufficient definition written to the
    // writable layer (/var/lib/apm/config), never the read-only /etc seed.
    let writable_config = aos_root(&system_dir).join("var/lib/apm/config/registries.d/sysreg.toml");
    let added = run_aos_package_json(
        &home,
        &system_dir,
        &[
            "--json",
            "registry",
            "--system",
            "add",
            "--no-verify",
            "--no-clone",
            url.as_str(),
            "--name",
            "sysreg",
            "--priority",
            "701",
        ],
        "add",
    )?;
    assert_eq!(added["action"], "registry_add");
    assert_eq!(added["status"], "added");
    assert_eq!(added["registry"], "sysreg");
    assert_eq!(added["name"], "sysreg");
    assert_eq!(added["url"], url);
    assert_eq!(added["priority"], 701);
    assert_eq!(added["enabled"], true);
    assert_eq!(added["tracking"], "default");
    assert_eq!(added["clone"], false);
    assert_eq!(added["synced"], false);
    assert_eq!(added["verification_disabled"], true);
    assert_eq!(
        added["config"],
        writable_config.to_string_lossy().to_string(),
        "registry --system add should write the /var writable config layer"
    );

    let config = fs::read_to_string(&writable_config)?;
    assert!(config.contains("name = \"sysreg\""), "{config}");
    assert!(config.contains(&format!("url = \"{url}\"")), "{config}");
    assert!(config.contains("priority = 701"), "{config}");
    assert!(
        !system_dir.join("registries.d/sysreg.toml").exists(),
        "registry --system add must never write the read-only /etc seed"
    );
    assert!(
        !home.join(".config/apm/registries.d/sysreg.toml").exists(),
        "registry --system add should not create a user config shadow file"
    );

    let registries = run_aos_package(&home, &system_dir, &["registry", "list"])?;
    assert!(
        registries.contains("sysreg"),
        "user-scope registry list did not see the /var system registry:\n{registries}"
    );

    Ok(())
}

#[test]
fn system_config_dir_override_supports_apm_registry_lifecycle() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");
    let registries_dir = system_dir.join("registries.d");
    let trust_dir = system_dir.join("trusted-keys.d");
    fs::create_dir_all(&registries_dir)?;
    fs::create_dir_all(&trust_dir)?;

    let system_config = registries_dir.join("sysreg.toml");
    let system_trust_key = trust_dir.join("sysreg.pub");
    fs::write(
        &system_config,
        "[registry]\nname = \"sysreg\"\nurl = \"https://registry.example/sysreg\"\n",
    )?;
    fs::write(&system_trust_key, "sysreg:Ed25519:YWJjZA==\n")?;

    let registries = run_aos_package(&home, &system_dir, &["registry", "list"])?;
    assert!(
        registries.contains("sysreg"),
        "apm registry list did not see the seeded system registry:\n{registries}"
    );

    // disable/enable a seeded registry write a minimal overlay to the writable
    // layer (here ~/.config/apm for user scope), never the read-only seed.
    let user_overlay = home.join(".config/apm/registries.d/sysreg.toml");

    let disabled = run_aos_package_json(
        &home,
        &system_dir,
        &["--json", "registry", "disable", "sysreg"],
        "disable",
    )?;
    assert_eq!(disabled["action"], "registry_disable");
    assert_eq!(disabled["status"], "disabled");
    assert_eq!(disabled["registry"], "sysreg");
    assert_eq!(disabled["enabled"], false);
    assert_eq!(
        disabled["config"],
        user_overlay.to_string_lossy().to_string(),
        "registry disable should write the writable overlay, not the seed"
    );
    let overlay = fs::read_to_string(&user_overlay)?;
    assert!(overlay.contains("enabled = false"), "{overlay}");
    assert!(
        !overlay.contains("url ="),
        "disable overlay should be a minimal delta:\n{overlay}"
    );
    assert!(
        !fs::read_to_string(&system_config)?.contains("enabled = false"),
        "the read-only seed must stay untouched by disable",
    );

    let enabled = run_aos_package_json(
        &home,
        &system_dir,
        &["--json", "registry", "enable", "sysreg"],
        "enable",
    )?;
    assert_eq!(enabled["action"], "registry_enable");
    assert_eq!(enabled["status"], "enabled");
    assert_eq!(enabled["registry"], "sysreg");
    assert_eq!(enabled["enabled"], true);
    assert_eq!(
        enabled["config"],
        user_overlay.to_string_lossy().to_string(),
        "registry enable should update the writable overlay",
    );
    assert!(fs::read_to_string(&user_overlay)?.contains("enabled = true"));

    // A seeded registry cannot be removed by apm — the seed must be blanked via
    // signed host configuration. The command is refused and nothing on disk is deleted.
    let output = run_aos_package_output(
        &home,
        &system_dir,
        &["registry", "remove", "sysreg", "--keep-local"],
    )?;
    assert!(
        !output.status.success(),
        "registry remove should refuse a seed-defined registry:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("defined by a read-only seed"),
        "remove error should explain the registry is seeded and must be blanked through host.nix:\n{text}"
    );
    assert!(
        system_config.exists() && system_trust_key.exists(),
        "a refused remove must leave the seed and its trust key in place",
    );

    Ok(())
}
