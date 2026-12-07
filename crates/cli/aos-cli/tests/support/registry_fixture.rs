//! Shared APR/APM registry fixture builders for `aos-cli` integration tests.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result};
use aos_registry_client::security::parse_signing_key;
use aos_registry_authoring::sshkey::Ed25519Keypair;

use crate::cli_harness::{current_platform, git_with_identity, restrict_private_key};

/// Returns the user-scoped local registry checkout path for `name`.
pub fn registry_dir(home: &Path, name: &str) -> PathBuf {
    home.join(".local/share/apm/registries").join(name)
}

/// Writes a minimal user-scope registry config so `--registry <name>` resolves.
pub fn write_registry_config(home: &Path, name: &str) -> Result<()> {
    let dir = home.join(".config/apm/registries.d");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join(format!("{name}.toml")),
        format!("[registry]\nname = \"{name}\"\nurl = \"file:///dev/null\"\n"),
    )?;
    Ok(())
}

/// Formats a single `[versions.platforms.<platform>]` stanza pointing at `store_path`.
pub fn fixture_platform_toml(platform: &str, store_path: &str) -> String {
    format!(
        r#"[versions.platforms.{platform}]
store_path = "{store_path}"
nar_hash = "sha256:placeholder"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []
"#,
    )
}

/// Builds a valid single-version package manifest targeting `x86_64-linux` and the host platform.
pub fn fixture_package_toml(name: &str, version: &str) -> String {
    let platform = current_platform();
    let store_path = format!("/nix/store/00000000000000000000000000000000-{name}-{version}");
    let mut toml = format!(
        r#"[package]
name = "{name}"
description = "Maintainer workflow fixture"
license = "MIT"
maintainer = "registry@example.com"

[[versions]]
version = "{version}"

{}
"#,
        fixture_platform_toml("x86_64-linux", &store_path),
    );
    if platform != "x86_64-linux" {
        toml.push('\n');
        toml.push_str(&fixture_platform_toml(&platform, &store_path));
    }
    toml
}

/// Writes `packages/f/fixture-tool.toml` at `version` into `registry`.
pub fn write_fixture_package_version(registry: &Path, version: &str) -> Result<()> {
    let package_dir = registry.join("packages/f");
    fs::create_dir_all(&package_dir)?;
    fs::write(
        package_dir.join("fixture-tool.toml"),
        fixture_package_toml("fixture-tool", version),
    )?;
    Ok(())
}

/// Extracts the first valid AOS signing public key token from CLI output.
pub fn extract_public_key(output: &str) -> Result<String> {
    output
        .lines()
        .filter_map(|line| {
            let value = line.split_whitespace().last()?;
            parse_signing_key(value).ok().map(|_| value.to_string())
        })
        .next()
        .with_context(|| format!("no public key line in output:\n{output}"))
}

/// Generates a deterministic Ed25519 keypair file and returns `(trust_key_line, private_key_path)`.
pub fn write_ed25519_keypair(
    home: &Path,
    registry: &str,
    seed: [u8; 32],
    name: &str,
) -> Result<(String, PathBuf)> {
    let keypair = Ed25519Keypair::from_seed(seed);
    let dir = home.join("fixture-keys");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{registry}-{name}.key"));
    fs::write(&path, keypair.to_openssh_private_key(name))?;
    restrict_private_key(&path)?;
    Ok((keypair.trust_key_line(registry), path))
}

/// Initializes a SHA-256 Git registry checkout with `registry.toml` and `keys.toml`.
///
/// Returns `Ok(None)` when the host `git` does not support `--object-format=sha256`.
pub fn init_sha256_registry(
    home: &Path,
    name: &str,
    initial_trust_key: Option<&str>,
    configure_git: impl Fn(&mut Command),
) -> Result<Option<PathBuf>> {
    let dir = registry_dir(home, name);
    fs::create_dir_all(&dir)?;

    let init = Command::new("git")
        .args(["init", "--object-format=sha256"])
        .current_dir(&dir)
        .output()
        .context("running git init --object-format=sha256")?;
    if !init.status.success() {
        return Ok(None);
    }

    fs::write(
        dir.join("registry.toml"),
        format!("[registry]\nname = \"{name}\"\n"),
    )?;
    let keys_toml = match initial_trust_key {
        Some(key) => format!("schema = 1\n\n[[keys]]\nid = \"initial\"\nkey = \"{key}\"\n"),
        None => "schema = 1\n".to_string(),
    };
    fs::write(dir.join("keys.toml"), keys_toml)?;
    git_with_identity(&dir, &["add", "-A"], &configure_git)?;
    git_with_identity(&dir, &["commit", "-m", "initial registry"], &configure_git)?;
    Ok(Some(dir))
}
