//! Unit tests for git-transport registry sync.

use aos_core::time::parse_iso8601_utc_secs;
use crate::provenance::PACKAGE_PROVENANCE_TRANSPARENCY_LOG;
use crate::security::{TrustedKey, key_fingerprint};
use super::*;
use crate::types::SigningConfig;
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

#[test]
fn configured_bootstrap_is_used_only_before_explicit_removal() {
    let tmp = tempfile::TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    let anchors = tmp.path().join("anchors");
    std::fs::create_dir_all(&anchors).unwrap();
    std::fs::write(anchors.join("core.pub"), "core:Ed25519:base64key\n").unwrap();
    let dirs = vec![writable.clone(), anchors];
    let configured = vec!["core:Ed25519:base64key".to_string()];
    let config = channel_config(None);

    let store = KeyStore::new(dirs.clone());
    assert_eq!(assemble_trusted_set(&store, &config).unwrap(), configured);

    assert!(
        store
            .remove_with_bootstrap_keys("core", &configured)
            .unwrap()
    );

    let restarted = KeyStore::new(dirs);
    assert!(
        assemble_trusted_set(&restarted, &config)
            .unwrap()
            .is_empty()
    );

    restarted
        .store(&TrustedKey {
            registry: "core".into(),
            algorithm: "Ed25519".into(),
            public_key: "base64key".into(),
            fingerprint: key_fingerprint("base64key"),
            source: crate::security::KeySource::Tofu,
        })
        .unwrap();
    assert_eq!(
        assemble_trusted_set(&restarted, &config).unwrap(),
        configured
    );
}

#[tokio::test]
async fn sync_rejects_removed_configuration_only_bootstrap_before_origin_access() {
    let tmp = tempfile::TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    let dirs = vec![writable];
    let store = KeyStore::new(dirs.clone());
    let configured = vec!["core:Ed25519:base64key".to_string()];
    store
        .remove_with_bootstrap_keys("core", &configured)
        .unwrap();

    let mut config = channel_config(None);
    config.url = "http://127.0.0.1:9/must-not-be-contacted".to_string();
    let cache = tmp.path().join("cache");
    let registries = tmp.path().join("registries");
    let mut state = RegistryState::default();
    let observer = aos_transfer::progress::NoopObserver;

    let error = sync_git(
        &config,
        &TrackingMode::Channel("stable".to_string()),
        &cache,
        &registries,
        &dirs,
        &mut state,
        &observer,
    )
    .await
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("requires signed metadata but no trusted key is available"),
        "{error:#}"
    );
    assert!(!cache.exists());
    assert!(!registries.exists());
}

#[test]
fn channel_release_keeps_verified_semver_tag_for_attestation() {
    let head = resolved_head_from_verified_release(verify::VerifiedRelease {
        semver: semver::Version::parse("1.4.0").unwrap(),
        commit: "a".repeat(40),
    });
    assert_eq!(head.release_tag.as_deref(), Some("1.4.0"));
    assert_eq!(head.commit, "a".repeat(40));
}

#[test]
fn release_trust_receipt_publication_is_atomic_and_invalidatable() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join(crate::registry::RELEASE_TRUST_RECEIPT);
    write_release_trust_receipt(&path, br#"{"release":"1.0.0"}"#).unwrap();
    write_release_trust_receipt(&path, br#"{"release":"1.1.0"}"#).unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{"release":"1.1.0"}"#
    );
    remove_release_trust_receipt(&path).unwrap();
    assert!(!path.exists());
    remove_release_trust_receipt(&path).unwrap();
}

#[test]
fn parse_iso8601_utc_secs_handles_epoch_and_leap_day() {
    assert_eq!(parse_iso8601_utc_secs("1970-01-01T00:00:00Z").unwrap(), 0);
    assert_eq!(
        parse_iso8601_utc_secs("2024-02-29T00:00:00Z").unwrap(),
        1_709_164_800,
    );
    assert!(parse_iso8601_utc_secs("2023-02-29T00:00:00Z").is_err());
}

#[test]
fn only_exact_version_requirements_are_immutable_pins() {
    let exact = semver::VersionReq::parse("=1.2.3").unwrap();
    let caret = semver::VersionReq::parse("^1.2").unwrap();
    let range = semver::VersionReq::parse(">=1.2, <2.0").unwrap();

    assert!(version_req_is_exact(&exact));
    assert!(tracking_mode_is_immutable_pin(&TrackingMode::Version(
        exact
    )));
    assert!(!version_req_is_exact(&caret));
    assert!(!tracking_mode_is_immutable_pin(&TrackingMode::Version(
        caret
    )));
    assert!(!version_req_is_exact(&range));
    assert!(!tracking_mode_is_immutable_pin(&TrackingMode::Version(
        range
    )));
}

#[test]
fn channel_refresh_error_reports_first_sync_without_observation() {
    let err = channel_refresh_error_at(
        &channel_config(Some(60)),
        &RegistryState::default(),
        "resolving channel partition",
        anyhow::anyhow!("offline"),
        parse_iso8601_utc_secs("2026-06-01T00:00:00Z").unwrap(),
    );
    let message = format!("{err:#}");
    assert!(message.contains("no previous successful freshness observation"));
    assert!(message.contains("offline"));
}

#[test]
fn channel_refresh_error_reports_fresh_failed_refresh() {
    let mut state = RegistryState {
        last_update: Some("2026-06-01T00:00:00Z".to_string()),
        ..RegistryState::default()
    };
    let err = channel_refresh_error_at(
        &channel_config(Some(120)),
        &state,
        "fetching git refs",
        anyhow::anyhow!("temporary 503"),
        parse_iso8601_utc_secs("2026-06-01T00:01:00Z").unwrap(),
    );
    let message = format!("{err:#}");
    assert!(message.contains("60s old"));
    assert!(!message.contains(" is stale "));

    state.last_update = Some("2026-06-01T00:02:30Z".to_string());
    let err = channel_refresh_error_at(
        &channel_config(Some(120)),
        &state,
        "fetching git refs",
        anyhow::anyhow!("temporary 503"),
        parse_iso8601_utc_secs("2026-06-01T00:02:00Z").unwrap(),
    );
    assert!(format!("{err:#}").contains("0s old"));
}

#[test]
fn channel_refresh_error_reports_stale_failed_refresh() {
    let state = RegistryState {
        last_update: Some("2026-06-01T00:00:00Z".to_string()),
        ..RegistryState::default()
    };
    let err = channel_refresh_error_at(
        &channel_config(Some(120)),
        &state,
        "resolving channel partition",
        anyhow::anyhow!("all partitions missing"),
        parse_iso8601_utc_secs("2026-06-01T00:02:01Z").unwrap(),
    );
    let message = format!("{err:#}");
    assert!(message.contains("is stale (121s old"));
    assert!(message.contains("max_staleness_seconds=120"));
    assert!(message.contains("all partitions missing"));
}

#[test]
fn channel_success_freshness_records_first_sync_and_advances() {
    assert!(
        channel_success_freshness_at(
            &channel_config(Some(120)),
            &RegistryState::default(),
            None,
            &semver::Version::parse("1.0.0").unwrap(),
            parse_iso8601_utc_secs("2026-06-01T00:00:00Z").unwrap(),
        )
        .unwrap()
    );

    let state = RegistryState {
        floor: Some("1.0.0".to_string()),
        last_update: Some("2026-06-01T00:00:00Z".to_string()),
        ..RegistryState::default()
    };
    assert!(
        channel_success_freshness_at(
            &channel_config(Some(120)),
            &state,
            state.floor.as_deref(),
            &semver::Version::parse("1.1.0").unwrap(),
            parse_iso8601_utc_secs("2026-06-02T00:00:00Z").unwrap(),
        )
        .unwrap()
    );
}

#[test]
fn channel_success_freshness_keeps_quiet_channel_within_window() {
    let state = RegistryState {
        floor: Some("1.0.0".to_string()),
        last_update: Some("2026-06-01T00:00:00Z".to_string()),
        ..RegistryState::default()
    };
    assert!(
        !channel_success_freshness_at(
            &channel_config(Some(120)),
            &state,
            state.floor.as_deref(),
            &semver::Version::parse("1.0.0").unwrap(),
            parse_iso8601_utc_secs("2026-06-01T00:01:00Z").unwrap(),
        )
        .unwrap()
    );
}

#[test]
fn channel_success_freshness_rejects_stale_unchanged_pointer() {
    let state = RegistryState {
        floor: Some("1.0.0".to_string()),
        last_update: Some("2026-06-01T00:00:00Z".to_string()),
        ..RegistryState::default()
    };
    let err = channel_success_freshness_at(
        &channel_config(Some(120)),
        &state,
        state.floor.as_deref(),
        &semver::Version::parse("1.0.0").unwrap(),
        parse_iso8601_utc_secs("2026-06-01T00:02:01Z").unwrap(),
    )
    .unwrap_err();
    let message = format!("{err:#}");
    assert!(message.contains("resolved unchanged release 1.0.0"));
    assert!(message.contains("is stale (121s old"));
    assert!(message.contains("frozen-but-valid channel pointer"));
}

#[test]
fn normalize_git_plus_https() {
    assert_eq!(
        normalize_git_url("git+https://github.com/andyl/registry.git"),
        "https://github.com/andyl/registry.git"
    );
}

#[test]
fn normalize_git_plus_ssh() {
    assert_eq!(
        normalize_git_url("git+ssh://git@github.com/andyl/registry.git"),
        "ssh://git@github.com/andyl/registry.git"
    );
}

#[test]
fn normalize_git_native() {
    assert_eq!(
        normalize_git_url("git://github.com/andyl/registry.git"),
        "git://github.com/andyl/registry.git"
    );
}

#[test]
fn chrono_now_format() {
    let now = chrono_now();
    // Should match ISO 8601 pattern: YYYY-MM-DDTHH:MM:SSZ
    assert_eq!(now.len(), 20);
    assert!(now.ends_with('Z'));
    assert_eq!(&now[4..5], "-");
    assert_eq!(&now[7..8], "-");
    assert_eq!(&now[10..11], "T");
    assert_eq!(&now[13..14], ":");
    assert_eq!(&now[16..17], ":");
}

#[test]
fn days_to_ymd_epoch() {
    // Unix epoch: 1970-01-01
    assert_eq!(aos_core::time::format_iso8601_utc(0), "1970-01-01T00:00:00Z");
}

#[test]
fn days_to_ymd_known_date() {
    // Well-known date: 2000-01-01 = day 10957.
    assert_eq!(
        aos_core::time::format_iso8601_utc(10_957 * 86_400),
        "2000-01-01T00:00:00Z"
    );
}

#[test]
fn days_to_ymd_leap_year() {
    // 2024-02-29 is a leap day (day 19782 from epoch).
    assert_eq!(
        aos_core::time::format_iso8601_utc(19_782 * 86_400),
        "2024-02-29T00:00:00Z"
    );
}

#[tokio::test]
async fn ensure_repo_creates_bare_repo() {
    let tmp = tempfile::TempDir::new().unwrap();
    let repo_dir = tmp.path().join("test.git");

    ensure_repo(&repo_dir, "https://example.com").await.unwrap();

    // HEAD file should exist in a bare repo.
    assert!(repo_dir.join("HEAD").exists());

    // Calling again should be a no-op.
    ensure_repo(&repo_dir, "https://example.com").await.unwrap();
    assert!(repo_dir.join("HEAD").exists());
}

#[tokio::test]
async fn explicit_branch_tracking_resolves_frontier_without_tags() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    let origin_dir = tmp.path().join("origin.git");
    let repo_dir = tmp.path().join("cache.git");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    let output = git(&work_dir)
        .args(["init", "--object-format=sha256"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;
    let output = git(&work_dir)
        .args(["checkout", "-b", "stable"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());

    tokio::fs::write(
        work_dir.join("registry.toml"),
        "[registry]\nname = \"test\"\n",
    )
    .await
    .unwrap();
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let output = git(&work_dir)
        .args(["commit", "-m", "initial"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let output = git(&work_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let expected = String::from_utf8_lossy(&output.stdout).trim().to_string();

    let output = git(tmp.path())
        .args([
            "init",
            "--bare",
            "--object-format=sha256",
            &origin_dir.to_string_lossy(),
        ])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let output = git(&origin_dir)
        .args(["symbolic-ref", "HEAD", "refs/heads/stable"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let output = git(&work_dir)
        .args(["remote", "add", "origin", &origin_dir.to_string_lossy()])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let output = git(&work_dir)
        .args(["push", "origin", "stable"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());

    ensure_repo(&repo_dir, &origin_dir.to_string_lossy())
        .await
        .unwrap();
    let progress = aos_transfer::progress::NoopObserver.transfer("test registry fetch", 0);
    fetch_refs(
        &repo_dir,
        &origin_dir.to_string_lossy(),
        &TrackingMode::Branch("stable".into()),
        false,
        &progress,
        &mut repo::VerifiedObjectGraph::new(&repo_dir),
        &reqwest::Client::new(),
    )
    .await
    .unwrap();
    let resolved = resolve_fetch_head(&repo_dir, &TrackingMode::Branch("stable".into()))
        .await
        .unwrap();

    assert_eq!(
        discover_default_channel(
            &repo_dir,
            &origin_dir.to_string_lossy(),
            &reqwest::Client::new()
        )
        .await
        .unwrap(),
        "stable"
    );
    assert!(
        resolve_fetch_head(&repo_dir, &TrackingMode::Default)
            .await
            .is_err()
    );
    assert_eq!(resolved.commit, expected);
    assert_eq!(resolved.release_tag, None);
    let output = git(&repo_dir).args(["tag", "-l"]).output().await.unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).trim().is_empty());
}

#[tokio::test]
async fn enforce_fast_forward_same_commit() {
    let tmp = tempfile::TempDir::new().unwrap();
    let repo_dir = tmp.path().join("test.git");
    ensure_repo(&repo_dir, "https://example.com").await.unwrap();

    // Same commit should always pass.
    let result = enforce_fast_forward(&repo_dir, "abc123", "abc123").await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn count_toml_files_empty_dir() {
    let tmp = tempfile::TempDir::new().unwrap();
    let count = count_toml_files(tmp.path()).await;
    assert_eq!(count, 0);
}

#[tokio::test]
async fn count_toml_files_with_packages() {
    let tmp = tempfile::TempDir::new().unwrap();
    let c_dir = tmp.path().join("c");
    tokio::fs::create_dir_all(&c_dir).await.unwrap();
    tokio::fs::write(c_dir.join("curl.toml"), "test")
        .await
        .unwrap();
    tokio::fs::write(c_dir.join("coreutils.toml"), "test")
        .await
        .unwrap();

    let z_dir = tmp.path().join("z");
    tokio::fs::create_dir_all(&z_dir).await.unwrap();
    tokio::fs::write(z_dir.join("zlib.toml"), "test")
        .await
        .unwrap();

    let count = count_toml_files(tmp.path()).await;
    assert_eq!(count, 3);
}

#[tokio::test]
async fn extract_packages_from_real_git_repo() {
    let tmp = tempfile::TempDir::new().unwrap();
    let repo_dir = tmp.path().join("registry.git");

    // Create a non-bare repo, add some package files, commit, then
    // test extraction.
    let work_dir = tmp.path().join("work");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    // Init a regular repo.
    let output = git(&work_dir).args(["init"]).output().await.unwrap();
    assert!(output.status.success());

    // Configure git user for commit.
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;

    // Create package files.
    let pkg_dir = work_dir.join("packages").join("c");
    tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
    tokio::fs::write(pkg_dir.join("curl.toml"), "[package]\nname = \"curl\"\n")
        .await
        .unwrap();
    tokio::fs::write(work_dir.join("keys.toml"), "schema = 1\n")
        .await
        .unwrap();
    let manifest = "[registry]\nname = \"canonical-registry\"\n";
    tokio::fs::write(work_dir.join("registry.toml"), manifest)
        .await
        .unwrap();

    // Add and commit.
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let _ = git(&work_dir)
        .args(["commit", "-m", "initial"])
        .output()
        .await;

    // Clone as bare repo.
    let output = git(&work_dir)
        .args([
            "clone",
            "--bare",
            &work_dir.to_string_lossy(),
            &repo_dir.to_string_lossy(),
        ])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());

    // Get the commit SHA.
    let output = git(&repo_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // Extract into output directory.
    let output_dir = tmp.path().join("extracted");
    extract_packages(&repo_dir, &commit, &output_dir)
        .await
        .unwrap();

    // The caller must preserve the cache long enough for verified reuse.
    let before = std::fs::metadata(output_dir.join("c/curl.toml")).unwrap();
    extract_packages(&repo_dir, &commit, &output_dir)
        .await
        .unwrap();
    let after = std::fs::metadata(output_dir.join("c/curl.toml")).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    // Verify extracted files.
    assert!(output_dir.join("c").join("curl.toml").exists());
    let content = tokio::fs::read_to_string(output_dir.join("c").join("curl.toml"))
        .await
        .unwrap();
    assert!(content.contains("curl"));

    let cache_dir = tmp.path().join("authenticated-cache");
    tokio::fs::create_dir_all(&cache_dir).await.unwrap();
    let outside = tmp.path().join("outside-registry.toml");
    tokio::fs::write(&outside, "must remain unchanged")
        .await
        .unwrap();
    std::os::unix::fs::symlink(&outside, cache_dir.join("registry.toml")).unwrap();

    extract_registry_cache_trust(&repo_dir, &commit, &cache_dir)
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(cache_dir.join("keys.toml"))
            .await
            .unwrap(),
        "schema = 1\n"
    );
    assert_eq!(
        tokio::fs::read_to_string(cache_dir.join("registry.toml"))
            .await
            .unwrap(),
        manifest
    );
    assert_eq!(
        tokio::fs::read_to_string(&outside).await.unwrap(),
        "must remain unchanged"
    );

    tokio::fs::remove_file(work_dir.join("registry.toml"))
        .await
        .unwrap();
    let removed_commit = commit_all(&work_dir, "remove registry identity").await;
    extract_registry_cache_trust(&work_dir, &removed_commit, &cache_dir)
        .await
        .unwrap();
    assert!(!cache_dir.join("registry.toml").exists());
    assert!(cache_dir.join("keys.toml").is_file());
}

#[tokio::test]
async fn extract_packages_verifies_sha256_full_pack_with_loose_floor() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    let cache_dir = tmp.path().join("cache.git");
    let pack_dir = tmp.path().join("packs");
    let output_dir = tmp.path().join("extracted");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    assert!(
        git(&work_dir)
            .args(["init", "--object-format=sha256"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;
    assert!(
        git(&work_dir)
            .args(["checkout", "-b", "stable"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );

    let package_dir = work_dir.join("packages").join("a");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    let package_path = package_dir.join("aos.toml");
    tokio::fs::write(
        &package_path,
        "[package]\nname = \"aos\"\n[[versions]]\nversion = \"test-1\"\n",
    )
    .await
    .unwrap();
    let _ = commit_all(&work_dir, "publish test-1").await;
    let expected = "[package]\nname = \"aos\"\n[[versions]]\nprevious = \"test-1\"\nversion = \"test-2\"\n";
    tokio::fs::write(&package_path, expected).await.unwrap();
    let expected_commit = commit_all(&work_dir, "publish test-2").await;

    let pack = crate::registry::pack::full_pack(&work_dir, &expected_commit, &pack_dir)
        .await
        .unwrap();
    ensure_repo(&cache_dir, "unused").await.unwrap();
    crate::registry::pack::index_pack(&cache_dir, &pack)
        .await
        .unwrap();

    // AOS dumb-HTTP origins retain every object loose. The consumer's
    // graph walk must identify any packed object that libgit2 reconstructed
    // under the wrong SHA-256 identity and replace it from that floor.
    let source_objects = repo::objects_dir(&work_dir).unwrap();
    let cache_objects = repo::objects_dir(&cache_dir).unwrap();
    loop {
        let missing =
            repo::missing_objects_blocking(&cache_dir, std::slice::from_ref(&expected_commit))
                .unwrap();
        if missing.is_empty() {
            break;
        }
        for oid in missing {
            let relative = Path::new(&oid[..2]).join(&oid[2..]);
            let target = cache_objects.join(&relative);
            tokio::fs::create_dir_all(target.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::copy(source_objects.join(relative), target)
                .await
                .unwrap();
        }
    }

    extract_packages(&cache_dir, &expected_commit, &output_dir)
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(output_dir.join("a").join("aos.toml"))
            .await
            .unwrap(),
        expected,
    );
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

#[tokio::test]
async fn extract_store_preserves_presence_semantics() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    // Commit 1: a registry WITHOUT a store/ tree (legacy).
    tokio::fs::create_dir_all(work_dir.join("packages").join("c"))
        .await
        .unwrap();
    tokio::fs::write(
        work_dir.join("packages").join("c").join("curl.toml"),
        "[package]\nname = \"curl\"\n",
    )
    .await
    .unwrap();
    let legacy_commit = commit_all(&work_dir, "legacy").await;

    // Commit 2: add a sharded store/ record.
    tokio::fs::create_dir_all(work_dir.join("store").join("r4"))
        .await
        .unwrap();
    tokio::fs::write(
        work_dir.join("store").join("r4").join("r4q1m2kp8v3x"),
        "nar:sha256:1b8m6vizwgzrbq6ks7yk3pnjnj91xbcrz0v6dyqgxqkj3ka2lkfy:10\n",
    )
    .await
    .unwrap();
    let mapped_commit = commit_all(&work_dir, "add store").await;

    // Commit 3: remove the store/ tree again.
    tokio::fs::remove_dir_all(work_dir.join("store"))
        .await
        .unwrap();
    let removed_commit = commit_all(&work_dir, "drop store").await;

    let store_dir = tmp.path().join("out-store");

    // Absent tree → NO local store/ directory (StoreMap reads not-present).
    extract_store(&work_dir, &legacy_commit, &store_dir)
        .await
        .unwrap();
    assert!(!store_dir.exists(), "absent store/ must leave no directory");

    // Present tree → extracted.
    extract_store(&work_dir, &mapped_commit, &store_dir)
        .await
        .unwrap();
    assert!(
        store_dir.join("r4").join("r4q1m2kp8v3x").exists(),
        "present store/ must be extracted"
    );

    // Dropped between syncs → stale local store/ is removed.
    extract_store(&work_dir, &removed_commit, &store_dir)
        .await
        .unwrap();
    assert!(
        !store_dir.exists(),
        "dropping store/ upstream must remove the stale local directory"
    );
}

#[tokio::test]
async fn extract_provenance_preserves_presence_semantics() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    // Commit 1: a legacy registry WITHOUT a provenance/ tree.
    tokio::fs::create_dir_all(work_dir.join("packages").join("w"))
        .await
        .unwrap();
    tokio::fs::write(
        work_dir.join("packages").join("w").join("web.toml"),
        "[package]\nname = \"web\"\n",
    )
    .await
    .unwrap();
    let legacy_commit = commit_all(&work_dir, "legacy").await;

    // Commit 2: add a generated provenance statement.
    let statement_dir = work_dir
        .join("provenance")
        .join("w")
        .join("web")
        .join("x86_64-linux");
    tokio::fs::create_dir_all(&statement_dir).await.unwrap();
    tokio::fs::write(statement_dir.join("abc.intoto.jsonl"), "statement v1\n")
        .await
        .unwrap();
    let provenance_commit = commit_all(&work_dir, "add provenance").await;

    // Commit 3: remove the provenance/ tree again.
    tokio::fs::remove_dir_all(work_dir.join("provenance"))
        .await
        .unwrap();
    let removed_commit = commit_all(&work_dir, "drop provenance").await;

    let provenance_dir = tmp.path().join("out-provenance");
    let extracted_statement = provenance_dir
        .join("w")
        .join("web")
        .join("x86_64-linux")
        .join("abc.intoto.jsonl");

    extract_provenance_tree(&work_dir, &legacy_commit, &provenance_dir)
        .await
        .unwrap();
    assert!(
        !provenance_dir.exists(),
        "absent provenance/ must leave no directory"
    );

    extract_provenance_tree(&work_dir, &provenance_commit, &provenance_dir)
        .await
        .unwrap();
    assert!(
        extracted_statement.exists(),
        "present provenance/ must be extracted"
    );
    let content = tokio::fs::read_to_string(&extracted_statement)
        .await
        .unwrap();
    assert_eq!(content, "statement v1\n");

    extract_provenance_tree(&work_dir, &removed_commit, &provenance_dir)
        .await
        .unwrap();
    assert!(
        !provenance_dir.exists(),
        "dropping provenance/ upstream must remove stale local statements"
    );
}

#[tokio::test]
async fn extract_provenance_materializes_declared_artifacts_at_cache_paths() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    let package_toml = |provenance: &str| {
        format!(
            r#"[package]
name = "web"
description = "web"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/hash-web"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "{provenance}"
"#
        )
    };

    let package_dir = work_dir.join("packages").join("w");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    let package_path = package_dir.join("web.toml");
    let custom_ref = "attestation/web.provenance.jsonl";
    tokio::fs::write(&package_path, package_toml(custom_ref))
        .await
        .unwrap();
    let custom_path = work_dir.join(custom_ref);
    tokio::fs::create_dir_all(custom_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&custom_path, "custom statement\n")
        .await
        .unwrap();
    write_empty_transparency_log(&work_dir).await;
    let custom_commit = commit_all(&work_dir, "custom provenance").await;

    let registry_cache_dir = tmp.path().join("cache").join("test-reg");
    let packages_dir = registry_cache_dir.join("packages");
    extract_packages(&work_dir, &custom_commit, &packages_dir)
        .await
        .unwrap();
    extract_provenance(
        &work_dir,
        &custom_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(registry_cache_dir.join(custom_ref))
            .await
            .unwrap(),
        "custom statement\n",
    );

    let artifact_path = registry_cache_dir.join(custom_ref);
    let before = std::fs::metadata(&artifact_path).unwrap();
    extract_provenance(
        &work_dir,
        &custom_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    let after = std::fs::metadata(&artifact_path).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    std::fs::write(&artifact_path, "changed statement\n").unwrap();
    extract_provenance(
        &work_dir,
        &custom_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&artifact_path).unwrap(),
        "custom statement\n"
    );

    let generated_ref = "provenance/w/web/x86_64-linux/abc.intoto.jsonl";
    tokio::fs::write(&package_path, package_toml(generated_ref))
        .await
        .unwrap();
    tokio::fs::remove_dir_all(work_dir.join("attestation"))
        .await
        .unwrap();
    let generated_path = work_dir.join(generated_ref);
    tokio::fs::create_dir_all(generated_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&generated_path, "generated statement\n")
        .await
        .unwrap();
    write_empty_transparency_log(&work_dir).await;
    let generated_commit = commit_all(&work_dir, "generated provenance").await;

    extract_packages(&work_dir, &generated_commit, &packages_dir)
        .await
        .unwrap();
    extract_provenance(
        &work_dir,
        &generated_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    assert!(
        !registry_cache_dir.join(custom_ref).exists(),
        "dropping a custom provenance ref must remove the stale cached artifact"
    );
    assert_eq!(
        tokio::fs::read_to_string(registry_cache_dir.join(generated_ref))
            .await
            .unwrap(),
        "generated statement\n",
    );
}

#[tokio::test]
async fn extract_provenance_rejects_missing_declared_artifact() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    let missing_ref = "attestation/a-missing.jsonl";
    let later_ref = "attestation/z-stale.jsonl";
    let package_dir = work_dir.join("packages").join("w");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    tokio::fs::write(
        package_dir.join("web.toml"),
        format!(
            r#"[package]
name = "web"
description = "web"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/hash-web"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "{missing_ref}"

[versions.platforms.aarch64-linux]
store_path = "/var/lib/store/hash-web-aarch64"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "{later_ref}"
"#
        ),
    )
    .await
    .unwrap();
    write_empty_transparency_log(&work_dir).await;
    let commit = commit_all(&work_dir, "missing provenance").await;

    let registry_cache_dir = tmp.path().join("cache").join("test-reg");
    let packages_dir = registry_cache_dir.join("packages");
    let stale_path = registry_cache_dir.join(missing_ref);
    let later_stale_path = registry_cache_dir.join(later_ref);
    tokio::fs::create_dir_all(stale_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&stale_path, "stale statement\n")
        .await
        .unwrap();
    tokio::fs::write(&later_stale_path, "later stale statement\n")
        .await
        .unwrap();
    extract_packages(&work_dir, &commit, &packages_dir)
        .await
        .unwrap();
    let err = extract_provenance(&work_dir, &commit, &packages_dir, &registry_cache_dir)
        .await
        .unwrap_err();

    assert!(
        format!("{err:#}").contains("declared by package metadata is missing"),
        "{err:#}",
    );
    assert!(
        !stale_path.exists(),
        "missing declared provenance must remove stale bytes at the same cache path"
    );
    assert!(
        !later_stale_path.exists(),
        "a failed earlier provenance ref must still remove stale bytes for later declared refs"
    );
}

#[tokio::test]
async fn extract_provenance_rejects_cache_owned_declared_artifact() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    let package_dir = work_dir.join("packages").join("w");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    tokio::fs::write(
        package_dir.join("web.toml"),
        r#"[package]
name = "web"
description = "web"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/hash-web"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "store/aa/bad.jsonl"
"#,
    )
    .await
    .unwrap();
    let commit = commit_all(&work_dir, "owned provenance target").await;

    let registry_cache_dir = tmp.path().join("cache").join("test-reg");
    let packages_dir = registry_cache_dir.join("packages");
    extract_packages(&work_dir, &commit, &packages_dir)
        .await
        .unwrap();
    let err = extract_provenance(&work_dir, &commit, &packages_dir, &registry_cache_dir)
        .await
        .unwrap_err();

    assert!(
        format!("{err:#}").contains("must not target a cache-owned subtree"),
        "{err:#}",
    );
}

#[tokio::test]
async fn fast_forward_with_real_commits() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    // Init repo.
    let _ = git(&work_dir).args(["init"]).output().await.unwrap();
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;

    // First commit.
    tokio::fs::write(work_dir.join("a.txt"), "a").await.unwrap();
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let _ = git(&work_dir)
        .args(["commit", "-m", "first"])
        .output()
        .await;

    let output = git(&work_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let commit1 = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // Second commit.
    tokio::fs::write(work_dir.join("b.txt"), "b").await.unwrap();
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let _ = git(&work_dir)
        .args(["commit", "-m", "second"])
        .output()
        .await;

    let output = git(&work_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let commit2 = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // Fast-forward: commit1 -> commit2 should pass.
    enforce_fast_forward(&work_dir, &commit1, &commit2)
        .await
        .unwrap();

    // Reverse: commit2 -> commit1 should fail (downgrade).
    let result = enforce_fast_forward(&work_dir, &commit2, &commit1).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("downgrade"), "got: {err}");
}
