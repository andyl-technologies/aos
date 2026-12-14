//! Discovery, trust-anchor masking, and invalid override checks for `APM_SYSTEM_CONFIG_DIR`.

use std::fs;
use std::process::Command;

use anyhow::{Context, Result, bail};

use super::harness::{run_apr, run_apr_json};

#[test]
fn system_config_dir_override_redirects_trusted_keys_and_registries() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");

    // Trusted keys placed under the redirected system root are visible to
    // user-scope lookups (the system trusted-keys.d is the user scope's
    // read-only fallback directory).
    let trust_dir = system_dir.join("trusted-keys.d");
    fs::create_dir_all(&trust_dir)?;
    fs::write(trust_dir.join("core.pub"), "core:Ed25519:YWJjZA==\n")?;

    let list = run_apr(&home, &system_dir, &["trust", "list", "core"])?;
    assert!(
        list.contains("core: Ed25519"),
        "trusted key under redirected system dir not listed:\n{list}"
    );

    // A registry config placed under the redirected system root is picked up
    // by registry discovery (the system registries.d is merged into the
    // user-scope view).
    let registries_dir = system_dir.join("registries.d");
    fs::create_dir_all(&registries_dir)?;
    fs::write(
        registries_dir.join("sysreg.toml"),
        "[registry]\nname = \"sysreg\"\nurl = \"https://registry.example/sysreg\"\n",
    )?;

    let registries = run_apr(&home, &system_dir, &["list"])?;
    assert!(
        registries.contains("sysreg"),
        "registry under redirected system dir not listed:\n{registries}"
    );

    // Without the override the same fixtures must be invisible (the default
    // /etc/apm does not contain them).
    let unredirected = Command::new(env!("CARGO_BIN_EXE_apr"))
        .env("HOME", &home)
        .env_remove("APM_SYSTEM_CONFIG_DIR")
        .args(["list"])
        .output()
        .context("running apr list without the override")?;
    let stdout = String::from_utf8_lossy(&unredirected.stdout);
    assert!(
        !stdout.contains("sysreg"),
        "fixture registry leaked without the override:\n{stdout}"
    );

    Ok(())
}

#[test]
fn system_config_dir_override_masks_system_trust_anchor_on_user_remove() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");
    let system_dir = tmp.path().join("etc-apm");
    let system_trust_dir = system_dir.join("trusted-keys.d");
    let user_key = home.join(".config/apm/trusted-keys.d/core.pub");
    let system_key = system_trust_dir.join("core.pub");
    let key_line = "core:Ed25519:YWJjZA==";
    fs::create_dir_all(&system_trust_dir)?;
    fs::write(&system_key, format!("{key_line}\n"))?;

    let listed = run_apr_json(
        &home,
        &system_dir,
        &["--json", "trust", "list", "core"],
        "trust list",
    )?;
    let entries = listed
        .as_array()
        .context("trust list JSON should be an array")?;
    assert_eq!(entries.len(), 1, "{listed}");
    let keys = entries[0]["keys"]
        .as_array()
        .context("trust list entry should contain a keys array")?;
    assert_eq!(keys.len(), 1, "{listed}");
    assert_eq!(keys[0]["source"], "PreInstalled");

    let removed = run_apr_json(
        &home,
        &system_dir,
        &["--json", "trust", "remove", "core"],
        "trust remove",
    )?;
    assert_eq!(removed["action"], "trust_remove");
    assert_eq!(removed["status"], "removed");
    assert_eq!(removed["registry"], "core");
    assert_eq!(removed["removed"], true);
    assert_eq!(
        fs::read_to_string(&system_key)?,
        format!("{key_line}\n"),
        "user-scope trust remove should not delete the system trust anchor"
    );
    assert_eq!(
        fs::read_to_string(&user_key)?,
        format!("# bootstrap disabled\n# revoked: {key_line}\n"),
        "user-scope trust remove should mask the system anchor from the user layer"
    );

    let listed = run_apr_json(
        &home,
        &system_dir,
        &["--json", "trust", "list", "core"],
        "trust list",
    )?;
    let entries = listed
        .as_array()
        .context("trust list JSON should be an array")?;
    let keys = entries[0]["keys"]
        .as_array()
        .context("trust list entry should contain a keys array")?;
    assert!(
        keys.is_empty(),
        "masked system trust anchor should not remain visible: {listed}"
    );

    let pinned = run_apr_json(
        &home,
        &system_dir,
        &["--json", "trust", "pin", "core", key_line],
        "trust pin",
    )?;
    assert_eq!(pinned["action"], "trust_pin");
    assert_eq!(pinned["status"], "pinned");
    assert_eq!(pinned["source"], "Tofu");
    assert_eq!(
        fs::read_to_string(&user_key)?,
        format!("{key_line}\n"),
        "pinning the same key explicitly should drop the user revocation"
    );
    assert_eq!(
        fs::read_to_string(&system_key)?,
        format!("{key_line}\n"),
        "trust pin should also leave the system trust anchor untouched"
    );

    let listed = run_apr_json(
        &home,
        &system_dir,
        &["--json", "trust", "list", "core"],
        "trust list",
    )?;
    let entries = listed
        .as_array()
        .context("trust list JSON should be an array")?;
    let keys = entries[0]["keys"]
        .as_array()
        .context("trust list entry should contain a keys array")?;
    assert_eq!(keys.len(), 1, "{listed}");
    assert_eq!(keys[0]["source"], "Tofu");

    Ok(())
}

#[test]
fn relative_system_config_dir_override_is_ignored() -> Result<()> {
    let tmp = tempfile::TempDir::new()?;
    let home = tmp.path().join("home");

    // A relative override must be ignored in favour of the default; the
    // command still works and simply sees no fixture registries.
    let output = Command::new(env!("CARGO_BIN_EXE_apr"))
        .env("HOME", &home)
        .env("APM_SYSTEM_CONFIG_DIR", "relative/apm")
        .args(["list"])
        .output()
        .context("running apr list with a relative override")?;
    if !output.status.success() {
        bail!(
            "apr list with relative override failed:\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(())
}
