//! End-to-end coverage for `apr origin config`, `apr origin upload`,
//! authoring clones, and verified signed-channel release workflows.

#[path = "support/cli_harness.rs"]
mod cli_harness;
#[path = "support/registry_fixture.rs"]
mod registry_fixture;

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use cli_harness::{
    StaticHttpServer, configure_fixture_git_identity, git_stdout, git_supports_sha256, output_text,
    run_apm_json as run_aos_package_json, run_apr, run_apr_err,
};
use registry_fixture::{
    extract_public_key, registry_dir, write_fixture_package_version, write_registry_config,
};
use serde_json::Value;
use tempfile::TempDir;

#[test]
fn apr_origin_config_requires_registry_config() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;

    let err = run_apr_err(
        &home,
        &[
            "origin",
            "config",
            "--upload-url",
            "s3://bucket/",
            "--registry",
            "core",
        ],
    )?;
    let text = output_text(&err);
    assert!(text.contains("has no config"), "{text}");
    assert!(text.contains("add <url>"), "{text}");

    Ok(())
}

#[test]
fn apr_origin_config_sets_shows_and_unsets_upload_defaults() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    write_registry_config(&home, "core")?;
    let config_path = home.join(".config/apm/registries.d/core.toml");

    // Set: destinations plus an S3 endpoint.
    let output = run_apr(
        &home,
        &[
            "origin",
            "config",
            "--upload-url",
            "s3://bucket/",
            "--upload-url",
            "file:///mirror",
            "--s3-endpoint",
            "https://s3.example",
            "--registry",
            "core",
        ],
    )?;
    assert!(output.contains("s3://bucket/"), "{output}");

    let config = fs::read_to_string(&config_path)?;
    assert!(config.contains("[registry.upload_auth]"), "{config}");
    assert!(
        config.contains("upload_urls = [\"s3://bucket/\", \"file:///mirror\"]"),
        "{config}",
    );
    assert!(
        config.contains("s3_endpoint = \"https://s3.example\""),
        "{config}"
    );
    // User-edited fields survive the rewrite.
    assert!(config.contains("url = \"file:///dev/null\""), "{config}");

    // Show: no setter flags prints the persisted defaults.
    let output = run_apr(&home, &["origin", "config", "--registry", "core"])?;
    assert!(output.contains("s3://bucket/"), "{output}");
    assert!(output.contains("https://s3.example"), "{output}");

    // Unset one field, the other survives.
    run_apr(
        &home,
        &[
            "origin",
            "config",
            "--unset",
            "s3-endpoint",
            "--registry",
            "core",
        ],
    )?;
    let config = fs::read_to_string(&config_path)?;
    assert!(!config.contains("s3_endpoint"), "{config}");
    assert!(config.contains("upload_urls"), "{config}");

    // Unsetting the last field removes the whole section.
    run_apr(
        &home,
        &[
            "origin",
            "config",
            "--unset",
            "upload-urls",
            "--registry",
            "core",
        ],
    )?;
    let config = fs::read_to_string(&config_path)?;
    assert!(!config.contains("[registry.upload_auth]"), "{config}");

    let output = run_apr(&home, &["origin", "config", "--registry", "core"])?;
    assert!(output.contains("No upload defaults configured"), "{output}");

    Ok(())
}

#[test]
fn apr_origin_config_rejects_setting_and_unsetting_the_same_field() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    write_registry_config(&home, "core")?;

    let err = run_apr_err(
        &home,
        &[
            "origin",
            "config",
            "--s3-endpoint",
            "https://s3.example",
            "--unset",
            "s3-endpoint",
            "--registry",
            "core",
        ],
    )?;
    let text = output_text(&err);
    assert!(
        text.contains("cannot both set and --unset 's3-endpoint'"),
        "{text}",
    );

    // Nothing was persisted by the refused invocation.
    let config = fs::read_to_string(home.join(".config/apm/registries.d/core.toml"))?;
    assert!(!config.contains("s3_endpoint"), "{config}");

    Ok(())
}

#[test]
fn apr_origin_upload_falls_back_to_persisted_upload_urls() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    if !git_supports_sha256(&home)? {
        eprintln!("skipping apr origin upload e2e: git cannot initialize a sha256 repository");
        return Ok(());
    }
    write_registry_config(&home, "core")?;
    run_apr(&home, &["create", "core"])?;

    // With neither flags nor persisted defaults the upload is refused,
    // pointing at both ways to provide a destination.
    let err = run_apr_err(&home, &["origin", "upload", "--registry", "core"])?;
    let text = output_text(&err);
    assert!(text.contains("--upload-url"), "{text}");
    assert!(text.contains("origin config"), "{text}");

    // Persist a file:// destination, then upload without any flag.
    let upload_dir = tmp.path().join("origin-upload");
    fs::create_dir_all(&upload_dir)?;
    let upload_url = format!("file://{}", upload_dir.display());
    run_apr(
        &home,
        &[
            "origin",
            "config",
            "--upload-url",
            &upload_url,
            "--registry",
            "core",
        ],
    )?;
    let output = run_apr(&home, &["origin", "upload", "--registry", "core"])?;
    assert!(output.contains("Uploaded"), "{output}");
    assert!(
        upload_dir.join("HEAD").exists(),
        "uploaded origin surface is missing HEAD in {}",
        upload_dir.display(),
    );

    Ok(())
}

#[test]
fn apr_commit_refuses_unsafe_paths_and_pre_staged_changes() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    if !git_supports_sha256(&home)? {
        eprintln!("skipping apr commit boundary test: git cannot initialize a sha256 repository");
        return Ok(());
    }
    run_apr(&home, &["create", "core"])?;
    let registry = registry_dir(&home, "core");
    write_fixture_package_version(&registry, "1.0.0")?;

    let unsafe_path = run_apr_err(
        &home,
        &[
            "commit",
            "../outside",
            "--message",
            "unsafe path",
            "--registry",
            "core",
        ],
    )?;
    assert!(
        output_text(&unsafe_path).contains("registry-relative path without '.' or '..'"),
        "{}",
        output_text(&unsafe_path),
    );

    git_stdout(
        &registry,
        &["add", "packages/f/fixture-tool.toml"],
        "staging fixture before apr commit",
    )?;
    let staged = run_apr_err(
        &home,
        &[
            "commit",
            "packages/f/fixture-tool.toml",
            "--message",
            "must not absorb staged state",
            "--registry",
            "core",
        ],
    )?;
    assert!(
        output_text(&staged).contains("already has staged changes"),
        "{}",
        output_text(&staged),
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_add_authoring_clone_creates_worktree_and_publishes_initial_release() -> Result<()> {
    let Some(env) = AuthoringCloneEnv::setup().await? else {
        return Ok(());
    };

    assert!(
        env.maintainer_registry.join(".git").is_dir(),
        "apr add should leave an authoring clone at {}",
        env.maintainer_registry.display(),
    );
    let inside = git_stdout(
        &env.maintainer_registry,
        &["rev-parse", "--is-inside-work-tree"],
        "checking maintainer clone worktree",
    )?;
    assert_eq!(inside, "true");
    let branch = git_stdout(
        &env.maintainer_registry,
        &["branch", "--show-current"],
        "checking maintainer clone branch",
    )?;
    assert_eq!(branch, env.default_branch);

    git_stdout(
        &env.maintainer_registry,
        &["rev-parse", "1.0.0^{tag}"],
        "checking release tag",
    )?;
    assert!(
        env.upload_dir.join("HEAD").exists(),
        "uploaded origin is missing HEAD in {}",
        env.upload_dir.display(),
    );
    assert!(
        env.upload_dir
            .join("releases/1/0/0/objects/info/packs")
            .exists(),
        "uploaded origin is missing release pack metadata in {}",
        env.upload_dir.display(),
    );

    let added = env.consumer_add_branch()?;
    assert_eq!(added["action"], "registry_add");
    assert_eq!(added["registry"], "origin-default-reg");
    assert_eq!(added["synced"], true, "{added}");
    assert_eq!(added["packages"], 1, "{added}");

    let listed = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "list", "--registry", "origin-default-reg"],
        "list",
    )?;
    assert_single_listed_package(&listed, "fixture-tool", "origin-default-reg", "1.0.0")?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_add_authoring_clone_updates_consumer_on_subsequent_release() -> Result<()> {
    let Some(env) = AuthoringCloneEnv::setup().await? else {
        return Ok(());
    };
    env.consumer_add_branch()?;

    env.commit_and_release("1.1.0", "publish fixture package update")?;

    let updated = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "update", "--registry", "origin-default-reg"],
        "update uploaded origin",
    )?;
    assert_single_registry_update(&updated, "origin-default-reg", 1, 1)?;

    let listed = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "list", "--registry", "origin-default-reg"],
        "list after uploaded origin update",
    )?;
    assert_single_listed_package(&listed, "fixture-tool", "origin-default-reg", "1.1.0")?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_release_channel_upload_supports_verified_consumer_sync_and_advance() -> Result<()> {
    let Some(env) = SignedChannelEnv::setup().await? else {
        return Ok(());
    };

    assert!(
        env.upload_dir.join("channels/stable/00").exists(),
        "uploaded signed channel is missing a partition in {}",
        env.upload_dir.display(),
    );

    let added = env.consumer_add_verified_channel()?;
    assert_eq!(added["action"], "registry_add");
    assert_eq!(added["registry"], "signed-reg");
    assert_eq!(added["synced"], true, "{added}");
    assert_eq!(added["packages"], 1, "{added}");
    assert_eq!(added["signing_required"], true, "{added}");
    assert_eq!(added["trusted_key_pinned"], true, "{added}");

    let listed = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "list", "--registry", "signed-reg"],
        "verified channel list",
    )?;
    assert_single_listed_package(&listed, "fixture-tool", "signed-reg", "1.0.0")?;

    env.publish_and_advance("1.1.0", "publish signed fixture package update")?;

    let updated = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "update", "--registry", "signed-reg"],
        "verified channel update",
    )?;
    assert_single_registry_update(&updated, "signed-reg", 1, 1)?;

    let listed = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "list", "--registry", "signed-reg"],
        "verified channel list after advance",
    )?;
    assert_single_listed_package(&listed, "fixture-tool", "signed-reg", "1.1.0")?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apr_release_channel_unpublish_removes_package_on_verified_consumer_update() -> Result<()> {
    let Some(env) = SignedChannelEnv::setup().await? else {
        return Ok(());
    };
    env.consumer_add_verified_channel()?;

    let key_str = env.key_path.to_str().context("unpublish key path utf-8")?;
    let unpublished = run_apr(
        &env.maintainer_home,
        &[
            "unpublish",
            "fixture-tool",
            "--registry",
            "signed-reg",
            "--key",
            key_str,
            "--message",
            "retire signed fixture package",
        ],
    )?;
    assert!(
        unpublished.contains("Removed package 'fixture-tool' entirely."),
        "{unpublished}",
    );
    assert!(
        unpublished.contains("Committed: retire signed fixture package"),
        "{unpublished}",
    );
    assert!(
        !env.maintainer_registry
            .join("packages/f/fixture-tool.toml")
            .exists(),
        "apr unpublish should remove the package file from the authoring clone",
    );
    let commit_message = git_stdout(
        &env.maintainer_registry,
        &["log", "-1", "--pretty=%B"],
        "checking signed unpublish commit message",
    )?;
    assert_eq!(commit_message, "retire signed fixture package");

    let release = run_apr(
        &env.maintainer_home,
        &[
            "release",
            "1.2.0",
            "--registry",
            "signed-reg",
            "--key",
            key_str,
            "--channel",
            "stable",
            "--count",
            "256",
            "--upload-url",
            &env.upload_url,
        ],
    )?;
    assert!(release.contains("Released signed-reg 1.2.0"), "{release}");
    assert!(
        release.contains("Advanced channel 'stable' 256 partition(s) to 1.2.0"),
        "{release}",
    );
    git_stdout(
        &env.maintainer_registry,
        &["rev-parse", "1.2.0^{tag}"],
        "checking post-unpublish release tag",
    )?;
    assert!(
        env.upload_dir
            .join("releases/1/2/0/objects/info/packs")
            .exists(),
        "uploaded origin is missing post-unpublish release pack metadata in {}",
        env.upload_dir.display(),
    );

    let updated = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "update", "--registry", "signed-reg"],
        "verified channel update after unpublish",
    )?;
    assert_eq!(updated["action"], "update");
    assert_eq!(updated["registry"], "signed-reg");
    assert_eq!(updated["updated"], 1, "{updated}");
    let registries = updated["registries"]
        .as_array()
        .context("post-unpublish update JSON should contain registries array")?;
    assert_eq!(registries.len(), 1, "{updated}");
    assert_eq!(registries[0]["registry"], "signed-reg");
    assert_eq!(registries[0]["status"], "updated");
    assert_eq!(registries[0]["packages"], 0, "{updated}");
    assert_eq!(registries[0]["added"], 0, "{updated}");
    assert_eq!(registries[0]["updated"], 0, "{updated}");
    assert_eq!(registries[0]["removed"], 1, "{updated}");

    let listed = run_aos_package_json(
        &env.consumer_home,
        &env.consumer_system_dir,
        &["--json", "list", "--registry", "signed-reg"],
        "verified channel list after unpublish",
    )?;
    assert_eq!(
        listed
            .as_array()
            .context("post-unpublish package list JSON should be an array")?
            .len(),
        0,
        "{listed}",
    );

    Ok(())
}

struct AuthoringCloneEnv {
    _tmp: TempDir,
    maintainer_home: PathBuf,
    maintainer_registry: PathBuf,
    consumer_home: PathBuf,
    consumer_system_dir: PathBuf,
    default_branch: String,
    release_key: PathBuf,
    upload_dir: PathBuf,
    upload_url: String,
    server: StaticHttpServer,
}

impl AuthoringCloneEnv {
    async fn setup() -> Result<Option<Self>> {
        let tmp = TempDir::new()?;
        let seed_home = tmp.path().join("seed-home");
        let maintainer_home = tmp.path().join("maintainer-home");
        let consumer_home = tmp.path().join("consumer-home");
        let consumer_system_dir = tmp.path().join("consumer-etc-apm");
        if !git_supports_sha256(&seed_home)? {
            eprintln!(
                "skipping apr add authoring clone e2e: git cannot initialize a sha256 repository"
            );
            return Ok(None);
        }

        run_apr(&seed_home, &["create", "origin-default-reg"])?;
        let seed_registry = registry_dir(&seed_home, "origin-default-reg");
        let default_branch = git_stdout(
            &seed_registry,
            &["symbolic-ref", "--short", "HEAD"],
            "reading seed registry branch",
        )?;
        let remote = tmp.path().join("origin-default.git");
        git_stdout(
            tmp.path(),
            &[
                "init",
                "--bare",
                "--object-format=sha256",
                remote.to_str().unwrap_or_default(),
            ],
            "initializing bare registry origin",
        )?;
        git_stdout(
            &seed_registry,
            &[
                "remote",
                "add",
                "origin",
                remote.to_str().unwrap_or_default(),
            ],
            "adding registry origin",
        )?;
        git_stdout(
            &seed_registry,
            &["push", "origin", &default_branch],
            "pushing seed registry",
        )?;

        let remote_url = format!("file://{}", remote.display());
        run_apr(
            &maintainer_home,
            &[
                "add",
                "--no-verify",
                &remote_url,
                "--name",
                "origin-default-reg",
                "--branch",
                &default_branch,
            ],
        )?;
        let maintainer_registry = registry_dir(&maintainer_home, "origin-default-reg");
        configure_fixture_git_identity(&maintainer_registry)?;

        run_apr(
            &maintainer_home,
            &["status", "--registry", "origin-default-reg"],
        )?;
        let key_output = run_apr(
            &maintainer_home,
            &[
                "keys",
                "generate",
                "release",
                "--registry",
                "origin-default-reg",
            ],
        )?;
        let release_key = maintainer_home.join(".config/apm/keys/origin-default-reg-release.key");
        assert!(
            release_key.exists(),
            "apr keys generate should write {}",
            release_key.display(),
        );
        let release_trust_key = extract_public_key(&key_output)?;
        run_apr(
            &maintainer_home,
            &[
                "keys",
                "add",
                "release",
                &release_trust_key,
                "--registry",
                "origin-default-reg",
            ],
        )?;

        let upload_dir = tmp.path().join("origin-default-upload");
        let upload_url = format!("file://{}", upload_dir.display());
        let server = StaticHttpServer::spawn(upload_dir.clone()).await?;
        let env = Self {
            _tmp: tmp,
            maintainer_home,
            maintainer_registry,
            consumer_home,
            consumer_system_dir,
            default_branch,
            release_key,
            upload_dir,
            upload_url,
            server,
        };
        env.commit_and_release("1.0.0", "publish fixture package metadata")?;
        Ok(Some(env))
    }

    fn commit_and_release(&self, version: &str, message: &str) -> Result<()> {
        write_fixture_package_version(&self.maintainer_registry, version)?;
        git_stdout(
            &self.maintainer_registry,
            &["add", "packages/f/fixture-tool.toml"],
            "staging fixture package",
        )?;
        git_stdout(
            &self.maintainer_registry,
            &["commit", "-m", message],
            "committing fixture package",
        )?;
        let release = run_apr(
            &self.maintainer_home,
            &[
                "release",
                version,
                "--registry",
                "origin-default-reg",
                "--key",
                self.release_key
                    .to_str()
                    .context("release key path utf-8")?,
            ],
        )?;
        assert!(
            release.contains(&format!("Released origin-default-reg {version}")),
            "{release}",
        );
        run_apr(
            &self.maintainer_home,
            &[
                "origin",
                "upload",
                "--registry",
                "origin-default-reg",
                "--upload-url",
                &self.upload_url,
            ],
        )?;
        Ok(())
    }

    fn consumer_add_branch(&self) -> Result<Value> {
        run_aos_package_json(
            &self.consumer_home,
            &self.consumer_system_dir,
            &[
                "--json",
                "registry",
                "add",
                &self.server.base_url(),
                "--no-verify",
                "--name",
                "origin-default-reg",
                "--branch",
                &self.default_branch,
            ],
            "registry add",
        )
    }
}

struct SignedChannelEnv {
    _tmp: TempDir,
    maintainer_home: PathBuf,
    maintainer_registry: PathBuf,
    consumer_home: PathBuf,
    consumer_system_dir: PathBuf,
    trust_key: String,
    key_path: PathBuf,
    upload_dir: PathBuf,
    upload_url: String,
    server: StaticHttpServer,
}

impl SignedChannelEnv {
    async fn setup() -> Result<Option<Self>> {
        let tmp = TempDir::new()?;
        let maintainer_home = tmp.path().join("maintainer-home");
        let consumer_home = tmp.path().join("consumer-home");
        let consumer_system_dir = tmp.path().join("consumer-etc-apm");
        if !git_supports_sha256(&maintainer_home)? {
            eprintln!("skipping signed channel e2e: git cannot initialize a sha256 repository");
            return Ok(None);
        }

        let key_output = run_apr(
            &maintainer_home,
            &["keys", "generate", "initial", "--registry", "signed-reg"],
        )?;
        let trust_key = extract_public_key(&key_output)?;
        let key_path = maintainer_home.join(".config/apm/keys/signed-reg-initial.key");
        let key_str = key_path.to_str().context("initial key path utf-8")?;

        run_apr(
            &maintainer_home,
            &[
                "create",
                "signed-reg",
                "--trust-key",
                &trust_key,
                "--key",
                key_str,
            ],
        )?;

        let maintainer_registry = registry_dir(&maintainer_home, "signed-reg");
        write_fixture_package_version(&maintainer_registry, "1.0.0")?;
        run_apr(
            &maintainer_home,
            &[
                "commit",
                "packages/f/fixture-tool.toml",
                "--message",
                "publish signed fixture package metadata",
                "--registry",
                "signed-reg",
                "--key",
                key_str,
            ],
        )?;

        let upload_dir = tmp.path().join("signed-reg-upload");
        let upload_url = format!("file://{}", upload_dir.display());
        let release = run_apr(
            &maintainer_home,
            &[
                "release",
                "1.0.0",
                "--registry",
                "signed-reg",
                "--key",
                key_str,
                "--channel",
                "stable",
                "--init-channel",
            ],
        )?;
        assert!(release.contains("Released signed-reg 1.0.0"), "{release}");
        run_apr(
            &maintainer_home,
            &[
                "origin",
                "upload",
                "--registry",
                "signed-reg",
                "--upload-url",
                &upload_url,
            ],
        )?;

        let server = StaticHttpServer::spawn(upload_dir.clone()).await?;
        Ok(Some(Self {
            _tmp: tmp,
            maintainer_home,
            maintainer_registry,
            consumer_home,
            consumer_system_dir,
            trust_key,
            key_path,
            upload_dir,
            upload_url,
            server,
        }))
    }

    fn consumer_add_verified_channel(&self) -> Result<Value> {
        run_aos_package_json(
            &self.consumer_home,
            &self.consumer_system_dir,
            &[
                "--json",
                "registry",
                "add",
                &self.server.base_url(),
                "--trust-key",
                &self.trust_key,
                "--name",
                "signed-reg",
                "--channel",
                "stable",
            ],
            "verified channel registry add",
        )
    }

    fn publish_and_advance(&self, version: &str, message: &str) -> Result<()> {
        let key_str = self.key_path.to_str().context("signing key path utf-8")?;
        write_fixture_package_version(&self.maintainer_registry, version)?;
        run_apr(
            &self.maintainer_home,
            &[
                "commit",
                "packages/f/fixture-tool.toml",
                "--message",
                message,
                "--registry",
                "signed-reg",
                "--key",
                key_str,
            ],
        )?;
        let release = run_apr(
            &self.maintainer_home,
            &[
                "release",
                version,
                "--registry",
                "signed-reg",
                "--key",
                key_str,
                "--channel",
                "stable",
                "--count",
                "256",
            ],
        )?;
        assert!(
            release.contains(&format!("Released signed-reg {version}")),
            "{release}",
        );
        assert!(
            release.contains(&format!(
                "Advanced channel 'stable' 256 partition(s) to {version}"
            )),
            "{release}",
        );
        run_apr(
            &self.maintainer_home,
            &[
                "origin",
                "upload",
                "--registry",
                "signed-reg",
                "--upload-url",
                &self.upload_url,
            ],
        )?;
        Ok(())
    }
}

fn assert_single_listed_package(
    listed: &Value,
    name: &str,
    registry: &str,
    version: &str,
) -> Result<()> {
    let entries = listed
        .as_array()
        .context("package list JSON should be an array")?;
    assert_eq!(entries.len(), 1, "{listed}");
    assert_eq!(entries[0]["name"], name);
    assert_eq!(entries[0]["registry"], registry);
    assert_eq!(entries[0]["version"], version);
    Ok(())
}

fn assert_single_registry_update(
    updated: &Value,
    registry: &str,
    packages: u64,
    updated_count: u64,
) -> Result<()> {
    assert_eq!(updated["action"], "update");
    assert_eq!(updated["registry"], registry);
    assert_eq!(updated["updated"], updated_count, "{updated}");
    let registries = updated["registries"]
        .as_array()
        .context("update JSON should contain registries array")?;
    assert_eq!(registries.len(), 1, "{updated}");
    assert_eq!(registries[0]["registry"], registry);
    assert_eq!(registries[0]["status"], "updated");
    assert_eq!(registries[0]["packages"], packages, "{updated}");
    assert_eq!(registries[0]["updated"], updated_count, "{updated}");
    Ok(())
}
