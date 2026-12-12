//! Unit tests for git-transport registry sync.

mod extraction;
mod policy;

use super::*;
use crate::provenance::PACKAGE_PROVENANCE_TRANSPARENCY_LOG;
use crate::security::{TrustedKey, key_fingerprint};
use crate::types::SigningConfig;
use aos_core::time::parse_iso8601_utc_secs;
use std::os::unix::fs::MetadataExt;
use tokio::process::Command;

/// Build a `git` command for fixture setup with the developer's global
/// and system config neutralized, so tests don't inherit `~/.gitconfig`
/// settings (gpg signing, hooks, templates, etc.). Repo-local identity is
/// still set explicitly by each test via `git config`.
fn git(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

fn channel_config(max_staleness_seconds: Option<u64>) -> RegistryConfig {
    RegistryConfig {
        name: "core".to_string(),
        url: "https://registry.example.com/core".to_string(),
        priority: 500,
        enabled: true,
        commit: None,
        branch: None,
        channel: Some("stable".to_string()),
        tag: None,
        version: None,
        pin: None,
        max_staleness_seconds,
        caches: Vec::new(),
        cache: Default::default(),
        upload_auth: None,
        signing_keys: Default::default(),
        signing: Some(SigningConfig {
            required: true,
            public_key: Some("core:Ed25519:base64key".to_string()),
            root_owner_signers: Vec::new(),
        }),
    }
}

/// Init a non-bare repo with a configured identity at `dir`.
async fn init_repo(dir: &Path) {
    tokio::fs::create_dir_all(dir).await.unwrap();
    assert!(
        git(dir)
            .args(["init"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    let _ = git(dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;
}

async fn commit_all(dir: &Path, message: &str) -> String {
    let _ = git(dir).args(["add", "-A"]).output().await;
    let _ = git(dir).args(["commit", "-m", message]).output().await;
    let output = git(dir).args(["rev-parse", "HEAD"]).output().await.unwrap();
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

async fn write_empty_transparency_log(dir: &Path) {
    let log = dir.join(PACKAGE_PROVENANCE_TRANSPARENCY_LOG);
    tokio::fs::create_dir_all(log.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(log, "").await.unwrap();
}
