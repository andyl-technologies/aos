//! Bootstrap key, channel freshness, URL normalization, and ref-tracking tests.

use super::*;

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
