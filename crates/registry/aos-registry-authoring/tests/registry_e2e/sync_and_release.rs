//! Git-native HTTP sync, static origin upload, release orchestration, and legacy-model rejection tests.

use std::ffi::OsStr;
use std::fs;

use anyhow::{Context, Result};
use aos_nix_cache::AuthOptions;
use aos_registry_authoring::registry::static_upload;
use aos_registry_authoring::registry_ops::{ReleaseTreeOptions, release_registry_tree};
use aos_registry_client::registry::{Registry, git};
use aos_registry_client::security::{verify_commit_signature, verify_tag_signature};
use aos_registry_format::consumer::{RegistryState, TrackingMode};

use crate::common::{RegistryFixture, StaticHttpServer};
use crate::helpers::{
    container_release_attachment, current_git_version, ensure_supported_stock_git, git_stdout,
    git_success, v,
};

#[tokio::test]
async fn fixture_syncs_git_native_registry_over_static_http() -> Result<()> {
    let fixture = RegistryFixture::new("aos-core")?;
    fixture.write_registry_toml_with_caches(&[
        ("https://cache-low.example/nar", 50),
        ("https://cache-high.example/nar", 900),
    ])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    let store_path = fixture.write_package("hello", "1.0.0")?;
    fixture.write_closure(&store_path)?;
    let source_commit = fixture.commit_all("release 1.0.0")?;
    let release_tag = fixture.signed_tag("1.0.0", "HEAD")?;

    assert_eq!(source_commit.len(), 64);
    assert_eq!(release_tag.len(), 64);
    assert!(verify_tag_signature(
        fixture.source_path(),
        "1.0.0",
        &[fixture.trusted_key().to_string()],
    )?);

    fixture.publish_bare_origin()?;
    assert!(!fixture.origin_path().join("bundle-list.toml").exists());
    let server = StaticHttpServer::spawn(fixture.origin_path().to_path_buf()).await?;
    let config = fixture.registry_config(server.base_url());
    let mut state = RegistryState::default();
    let result = git::sync_git(
        &config,
        &TrackingMode::Branch("main".into()),
        fixture.cache_dir(),
        fixture.registries_dir(),
        &fixture.trusted_keys_dirs(),
        &mut state,
        &fixture.printer(),
    )
    .await?;

    assert_eq!(result.new_commit, source_commit);
    assert_eq!(result.packages_added, 1);
    assert_eq!(state.last_commit.as_deref(), Some(source_commit.as_str()));
    assert!(state.last_update.is_some());
    assert!(
        fixture
            .cache_dir()
            .join("aos-core/packages/h/hello.toml")
            .exists()
    );
    assert!(
        fixture
            .registries_dir()
            .join("aos-core/registry.toml")
            .exists()
    );

    let registry = Registry::load(fixture.cache_dir(), &config, "x86_64-linux")?;
    let package = registry.get("hello").expect("synced package exists");
    assert_eq!(package.version, "1.0.0");
    assert_eq!(package.store_path, store_path);

    let saved = fixture.assert_state_roundtrip(&state)?;
    assert_eq!(saved.last_commit, state.last_commit);
    assert_eq!(saved.last_update, state.last_update);
    Ok(())
}

#[tokio::test]
async fn static_origin_upload_e2e_syncs_uploaded_filesystem_destination() -> Result<()> {
    let (version_text, version) = current_git_version()?;
    ensure_supported_stock_git(&version_text, version)?;

    let fixture = RegistryFixture::new("origin-upload")?;
    fixture.write_registry_toml_with_caches(&[])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    let store_path = fixture.write_package("hello", "1.0.0")?;
    fixture.write_closure(&store_path)?;
    let source_commit = fixture.commit_all("release 1.0.0")?;
    fixture.publish_bare_origin()?;
    git_success(fixture.origin_path(), &["repack", "-ad"])?;
    git_success(fixture.origin_path(), &["update-server-info"])?;

    let uploaded = tempfile::TempDir::new()?;
    let upload_urls = vec![format!("file://{}", uploaded.path().display())];
    let report = static_upload::upload_static_origin_to_all(
        fixture.origin_path(),
        &upload_urls,
        &AuthOptions::default(),
        false,
        &fixture.printer(),
    )
    .await?;
    assert!(report.files > 0);
    assert!(uploaded.path().join("HEAD").exists());
    assert!(uploaded.path().join("info/refs").exists());
    assert!(uploaded.path().join("objects/info").exists());
    let uploaded_pack_dir = uploaded.path().join("objects/pack");
    assert!(
        fs::read_dir(&uploaded_pack_dir)?
            .filter_map(std::result::Result::ok)
            .any(|entry| entry.path().extension() == Some(OsStr::new("idx")))
    );

    let server = StaticHttpServer::spawn(uploaded.path().to_path_buf()).await?;
    let stock_clone = tempfile::TempDir::new()?;
    let clone_path = stock_clone.path().join("registry");
    let clone_output = tokio::process::Command::new("git")
        .env_remove("LD_LIBRARY_PATH")
        .env("GIT_SMART_HTTP", "0")
        .arg("clone")
        .arg(server.base_url())
        .arg(&clone_path)
        .output()
        .await?;
    if !clone_output.status.success() {
        anyhow::bail!(
            "stock dumb-HTTP clone failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&clone_output.stdout),
            String::from_utf8_lossy(&clone_output.stderr),
        );
    }
    assert_eq!(
        git_stdout(
            &clone_path,
            &["rev-parse", &format!("{source_commit}^{{commit}}")],
        )?,
        source_commit
    );

    let config = fixture.registry_config(server.base_url());
    let mut state = RegistryState::default();
    let result = git::sync_git(
        &config,
        &TrackingMode::Branch("main".into()),
        fixture.cache_dir(),
        fixture.registries_dir(),
        &fixture.trusted_keys_dirs(),
        &mut state,
        &fixture.printer(),
    )
    .await?;

    assert_eq!(result.new_commit, source_commit);
    assert_eq!(state.last_commit.as_deref(), Some(source_commit.as_str()));
    let registry = Registry::load(fixture.cache_dir(), &config, "x86_64-linux")?;
    let package = registry.get("hello").expect("synced package exists");
    assert_eq!(package.store_path, store_path);

    Ok(())
}

#[tokio::test]
async fn release_orchestrator_e2e_uploads_channel_origin_and_syncs_consumer() -> Result<()> {
    let fixture = RegistryFixture::new("release-orchestrator")?;
    // A catalog with store roots must advertise a binary cache.
    fixture.write_registry_toml_with_caches(&[("https://cache.example/nar", 100)])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    let store_path = fixture.write_package("hello", "1.1.0")?;
    fixture.write_closure(&store_path)?;
    let source_commit = fixture.commit_all("release 1.1.0")?;

    // The closure is already published at the origin, so cache generation
    // skips it without reading a local Nix store.
    let uploaded = tempfile::TempDir::new()?;
    let store_hash = store_path
        .strip_prefix("/nix/store/")
        .and_then(|rest| rest.split_once('-'))
        .map(|(hash, _)| hash)
        .context("fixture store path has a hash")?;
    fs::write(
        uploaded.path().join(format!("{store_hash}.narinfo")),
        b"narinfo",
    )?;
    let options = ReleaseTreeOptions {
        version: v("1.1.0"),
        signing_key: fixture.private_key_path().to_string_lossy().into_owned(),
        tuf_signing_keys: Vec::new(),
        channel: Some("stable".into()),
        init_channel: true,
        count: None,
        partitions: None,
        cache_dir: fixture.cache_dir().join("release-cache"),
        cache_key: None,
        cache_url: None,
        cache_url_explicit: false,
        cache_priority: 40,
        cache_priority_explicit: false,
        has_store_roots: false,
        no_skip: false,
        upload_urls: vec![format!("file://{}", uploaded.path().display())],
        upload_auth: AuthOptions::default(),
        dry_run: false,
        resume: false,
        jobs: None,
        store_publish: None,
        container_release: None,
        cache_max_age_days: 30,
    };

    let report = release_registry_tree(
        fixture.source_path(),
        "release-orchestrator",
        &options,
        &fixture.printer(),
    )
    .await?;
    let release_commit = git_stdout(fixture.source_path(), &["rev-parse", "1.1.0^{commit}"])?;
    git_success(
        fixture.source_path(),
        &[
            "merge-base",
            "--is-ancestor",
            &source_commit,
            &release_commit,
        ],
    )?;

    assert!(
        report
            .full_pack
            .as_deref()
            .is_some_and(|name| name.starts_with("pack-"))
    );
    assert!(report.deltas.is_empty());
    assert!(report.uploaded_files.unwrap_or_default() > 0);
    assert!(verify_tag_signature(
        fixture.source_path(),
        "1.1.0",
        &[fixture.trusted_key().to_string()],
    )?);
    assert!(uploaded.path().join("channels/stable/00").exists());
    assert!(
        uploaded
            .path()
            .join("releases/1/1/0/objects/pack")
            .read_dir()?
            .any(|entry| {
                entry
                    .ok()
                    .and_then(|entry| entry.file_name().into_string().ok())
                    .is_some_and(|name| name.starts_with("pack-") && name.ends_with(".pack"))
            })
    );
    assert!(
        uploaded
            .path()
            .join("releases/1/1/0/objects/pack")
            .read_dir()?
            .any(|entry| {
                entry
                    .ok()
                    .and_then(|entry| entry.file_name().into_string().ok())
                    .is_some_and(|name| name.starts_with("pack-") && name.ends_with(".idx"))
            })
    );

    let server = StaticHttpServer::spawn(uploaded.path().to_path_buf()).await?;
    let config = fixture.signed_registry_config(server.base_url(), "stable");
    let mut state = RegistryState::default();
    let result = git::sync_git(
        &config,
        &TrackingMode::Channel("stable".into()),
        fixture.cache_dir(),
        fixture.registries_dir(),
        &fixture.trusted_keys_dirs(),
        &mut state,
        &fixture.printer(),
    )
    .await?;

    assert_eq!(result.new_commit, release_commit);
    assert_eq!(state.floor.as_deref(), Some("1.1.0"));
    for path in [
        "tuf/root.json",
        "tuf/targets.json",
        "tuf/snapshot.json",
        "tuf/timestamp.json",
    ] {
        let spec = format!("{release_commit}:{path}");
        git_success(fixture.source_path(), &["cat-file", "-e", &spec])?;
    }
    assert_eq!(state.tuf_root_version, Some(1));
    assert_eq!(state.tuf_targets_version, Some(1));
    assert_eq!(state.tuf_snapshot_version, Some(1));
    assert_eq!(state.tuf_timestamp_version, Some(1));
    let registry = Registry::load(fixture.cache_dir(), &config, "x86_64-linux")?;
    let package = registry.get("hello").expect("synced package exists");
    assert_eq!(package.store_path, store_path);

    Ok(())
}

#[tokio::test]
async fn release_orchestrator_commits_container_sidecar_before_signed_tag_and_resumes_exactly()
-> Result<()> {
    let fixture = RegistryFixture::new("container-release")?;
    fixture.write_registry_toml_with_caches(&[])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    fixture.commit_all("initialize container registry")?;

    let attachment = container_release_attachment("1.0.0")?;
    let mut options = ReleaseTreeOptions {
        version: v("1.0.0"),
        signing_key: fixture.private_key_path().to_string_lossy().into_owned(),
        tuf_signing_keys: Vec::new(),
        channel: None,
        init_channel: false,
        count: None,
        partitions: None,
        cache_dir: fixture.cache_dir().join("release-cache"),
        cache_key: None,
        cache_url: None,
        cache_url_explicit: false,
        cache_priority: 40,
        cache_priority_explicit: false,
        has_store_roots: false,
        no_skip: false,
        upload_urls: Vec::new(),
        upload_auth: AuthOptions::default(),
        dry_run: true,
        resume: false,
        jobs: None,
        store_publish: None,
        container_release: Some(attachment.clone()),
        cache_max_age_days: 30,
    };

    let initial_head = git_stdout(fixture.source_path(), &["rev-parse", "HEAD"])?;
    release_registry_tree(
        fixture.source_path(),
        fixture.name(),
        &options,
        &fixture.printer(),
    )
    .await?;
    assert_eq!(
        git_stdout(fixture.source_path(), &["rev-parse", "HEAD"])?,
        initial_head
    );
    assert!(
        !fixture
            .source_path()
            .join("containers/v1/index.json")
            .exists()
    );

    options.dry_run = false;
    release_registry_tree(
        fixture.source_path(),
        fixture.name(),
        &options,
        &fixture.printer(),
    )
    .await?;

    let tagged_commit = git_stdout(fixture.source_path(), &["rev-parse", "1.0.0^{commit}"])?;
    let sidecar_commit = git_stdout(
        fixture.source_path(),
        &["log", "-1", "--format=%H", "--", "containers/v1/index.json"],
    )?;
    git_success(
        fixture.source_path(),
        &[
            "merge-base",
            "--is-ancestor",
            &sidecar_commit,
            &tagged_commit,
        ],
    )?;
    assert!(verify_commit_signature(
        fixture.source_path(),
        &sidecar_commit,
        &[fixture.trusted_key().to_string()],
    )?);
    assert!(verify_tag_signature(
        fixture.source_path(),
        "1.0.0",
        &[fixture.trusted_key().to_string()],
    )?);
    assert_eq!(
        git_stdout(
            fixture.source_path(),
            &["show", "1.0.0^{commit}:containers/v1/index.json"],
        )?
        .as_bytes(),
        attachment.canonical_bytes
    );

    options.resume = true;
    let resume_head = git_stdout(fixture.source_path(), &["rev-parse", "HEAD"])?;
    release_registry_tree(
        fixture.source_path(),
        fixture.name(),
        &options,
        &fixture.printer(),
    )
    .await?;
    assert_eq!(
        git_stdout(fixture.source_path(), &["rev-parse", "HEAD"])?,
        resume_head
    );

    options
        .container_release
        .as_mut()
        .expect("container attachment")
        .canonical_bytes
        .push(b' ');
    let error = release_registry_tree(
        fixture.source_path(),
        fixture.name(),
        &options,
        &fixture.printer(),
    )
    .await
    .expect_err("resume rejects different exact sidecar bytes");
    assert!(format!("{error:#}").contains("different containers/v1/index.json bytes"));
    assert_eq!(
        git_stdout(fixture.source_path(), &["rev-parse", "HEAD"])?,
        resume_head
    );
    assert!(git_stdout(fixture.source_path(), &["status", "--porcelain"])?.is_empty());

    Ok(())
}

#[tokio::test]
async fn legacy_bundle_only_http_origin_fails_with_clean_break_error() -> Result<()> {
    let fixture = RegistryFixture::new("legacy-only")?;
    fs::create_dir_all(fixture.origin_path())?;
    fs::write(
        fixture.origin_path().join("bundle-list.toml"),
        "schema = 1\n[[bundles]]\nname = \"legacy.bundle\"\n",
    )?;

    let server = StaticHttpServer::spawn(fixture.origin_path().to_path_buf()).await?;
    let config = fixture.registry_config(server.base_url());
    let mut state = RegistryState::default();
    let err = git::sync_git(
        &config,
        &TrackingMode::Branch("main".into()),
        fixture.cache_dir(),
        fixture.registries_dir(),
        &fixture.trusted_keys_dirs(),
        &mut state,
        &fixture.printer(),
    )
    .await
    .expect_err("legacy bundle-only origin is rejected by model gate");

    let message = format!("{err:#}");
    assert!(
        message.contains("legacy bundle-mode registry"),
        "got: {message}",
    );
    assert!(
        message.contains("no longer supports the bundle/creation_token registry model"),
        "got: {message}",
    );
    assert!(state.last_commit.is_none());
    assert!(state.floor.is_none());
    Ok(())
}

#[tokio::test]
async fn dual_surface_http_origin_prefers_git_native_over_legacy_manifest() -> Result<()> {
    let fixture = RegistryFixture::new("dual-surface")?;
    fixture.write_registry_toml_with_caches(&[])?;
    fixture.write_gitattributes()?;
    let store_path = fixture.write_package("hello", "2.0.0")?;
    fixture.write_closure(&store_path)?;
    let source_commit = fixture.commit_all("release 2.0.0")?;
    fixture.publish_bare_origin()?;
    fs::write(
        fixture.origin_path().join("bundle-list.toml"),
        "schema = 1\n[[bundles]]\nname = \"legacy.bundle\"\n",
    )?;

    let server = StaticHttpServer::spawn(fixture.origin_path().to_path_buf()).await?;
    let config = fixture.registry_config(server.base_url());
    let mut state = RegistryState::default();
    let result = git::sync_git(
        &config,
        &TrackingMode::Branch("main".into()),
        fixture.cache_dir(),
        fixture.registries_dir(),
        &fixture.trusted_keys_dirs(),
        &mut state,
        &fixture.printer(),
    )
    .await?;

    assert_eq!(result.new_commit, source_commit);
    assert_eq!(state.last_commit.as_deref(), Some(source_commit.as_str()));
    let registry = Registry::load(fixture.cache_dir(), &config, "x86_64-linux")?;
    let package = registry.get("hello").expect("synced package exists");
    assert_eq!(package.version, "2.0.0");
    assert_eq!(package.store_path, store_path);
    Ok(())
}
