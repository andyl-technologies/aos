//! Unit tests for authoring clone initialization, command classification, and upload auth mapping.

use std::fs;

use aos_cli_ui::output::Printer;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::consumer_ops::RegistryAddRequest;
use aos_registry_client::types::{ApmSettings, ProfileScope};
use aos_registry_format::consumer::{RegistryConfig, RegistryState, RegistryUploadAuthConfig};
use tempfile::TempDir;

use crate::authoring_clone::init_sha256_authoring_repository;
use crate::{CacheUploadAuthArgs, RegistryCommand, is_read_only, registry_add, registry_remove};

#[test]
fn authoring_repository_uses_sha256_object_format() {
    let clone_dir = TempDir::new().unwrap();
    let repo = init_sha256_authoring_repository(clone_dir.path()).unwrap();

    assert!(!repo.is_bare());
    assert_eq!(repo.object_format(), git2::ObjectFormat::Sha256);
    assert_eq!(repo.path(), clone_dir.path().join(".git"));
}

fn make_config(
    tmp: &TempDir,
    registries: Vec<(RegistryConfig, Option<RegistryState>)>,
) -> ApmConfig {
    let config_dir = tmp.path().join("config");
    let registries_dir = config_dir.join("registries.d");
    fs::create_dir_all(&registries_dir).unwrap();

    for (reg_config, _) in &registries {
        let content = format!(
            "[registry]\nname = \"{}\"\nurl = \"{}\"\npriority = {}\n",
            reg_config.name, reg_config.url, reg_config.priority,
        );
        fs::write(
            registries_dir.join(format!("{}.toml", reg_config.name)),
            &content,
        )
        .unwrap();
    }

    let profile_dir = tmp.path().join("profile");
    fs::create_dir_all(profile_dir.join("meta")).unwrap();
    fs::write(
        profile_dir.join("state.json"),
        r#"{"current_generation": 0, "next_generation": 1}"#,
    )
    .unwrap();

    ApmConfig {
        settings: ApmSettings::default(),
        registries,
        scope: ProfileScope::User,
    }
}

fn reg_config(name: &str, priority: u32) -> RegistryConfig {
    RegistryConfig {
        name: name.into(),
        url: format!("https://registry.example.com/{name}"),
        priority,
        enabled: true,
        commit: None,
        branch: None,
        channel: None,
        tag: None,
        version: None,
        pin: None,
        max_staleness_seconds: None,
        caches: Vec::new(),
        cache: Default::default(),
        upload_auth: None,
        signing_keys: Default::default(),
        signing: None,
    }
}

#[tokio::test]
async fn registry_add_rejects_duplicate() {
    let tmp = TempDir::new().unwrap();
    let config = make_config(&tmp, vec![(reg_config("core", 500), None)]);

    let printer = Printer::new(0, true, false);
    let request = RegistryAddRequest {
        url: "https://registry.aos.dev/core",
        name_override: None,
        priority: 500,
        commit: None,
        branch: None,
        channel: None,
        tag: None,
        version: None,
        trust_keys: &[],
        no_verify: false,
        clone: false,
    };
    let result = registry_add(&config, &request, &printer).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("already exists"), "got: {err}");
}

#[tokio::test]
async fn registry_remove_not_found() {
    let tmp = TempDir::new().unwrap();
    let config = make_config(&tmp, vec![]);

    let printer = Printer::new(0, true, false);
    let result = registry_remove(&config, "nonexistent", false, false, &printer).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("not found"), "got: {err}");
}

#[test]
fn is_read_only_classifies_registry_authoring_commands() {
    use clap::Parser;

    #[derive(Parser)]
    struct TestRegistryCli {
        #[command(subcommand)]
        command: RegistryCommand,
    }

    let parse = |arguments: &[&str]| {
        TestRegistryCli::try_parse_from(std::iter::once("apr").chain(arguments.iter().copied()))
            .expect("test registry command parses")
            .command
    };

    for arguments in [
        &["list"][..],
        &["verify"][..],
        &["branch", "list"][..],
        &["cache", "gc", "--dry-run"][..],
        &["origin", "config"][..],
        &["stage", "list"][..],
        &["stage", "show", "candidate-1"][..],
    ] {
        assert!(is_read_only(&parse(arguments)));
    }

    assert!(!is_read_only(&parse(&[
        "origin",
        "config",
        "--token-file",
        "/tmp/token.txt",
    ])));

    assert!(!is_read_only(&parse(&[
        "stage",
        "discard",
        "candidate-1",
        "--stage-revision",
        "1",
    ])));
    assert!(!is_read_only(&parse(&["create", "example"])));
}

#[test]
fn cache_upload_auth_args_preserve_explicit_hub_selectors_from_config_and_cli() {
    let config = RegistryUploadAuthConfig {
        hub_origin: Some("https://configured-hub.example.test".into()),
        hub_registry: Some("configured-registry".into()),
        upload_urls: vec!["https://unrelated.example.test/static".into()],
        ..Default::default()
    };
    let from_config = CacheUploadAuthArgs::default().auth_options_with_config(Some(&config));
    assert_eq!(from_config.hub_origin, config.hub_origin);
    assert_eq!(from_config.hub_registry, config.hub_registry);

    let args = CacheUploadAuthArgs {
        hub_origin: Some("https://selected-hub.example.test".into()),
        ..Default::default()
    };
    let merged = args.auth_options_with_config(Some(&config));
    assert_eq!(merged.hub_origin, args.hub_origin);
    assert_eq!(merged.hub_registry, config.hub_registry);

    let explicit = CacheUploadAuthArgs {
        hub_origin: args.hub_origin.clone(),
        hub_registry: Some("selected-registry".into()),
        ..Default::default()
    };
    let from_cli = explicit.auth_options();
    assert_eq!(from_cli.hub_origin, explicit.hub_origin);
    assert_eq!(from_cli.hub_registry, explicit.hub_registry);

    let generic = RegistryUploadAuthConfig {
        upload_urls: config.upload_urls.clone(),
        ..Default::default()
    };
    let generic = CacheUploadAuthArgs::default().auth_options_with_config(Some(&generic));
    assert!(generic.hub_origin.is_none() && generic.hub_registry.is_none());
}

#[test]
fn cache_upload_auth_args_map_to_backend_options() {
    let args = CacheUploadAuthArgs {
        token: Some("token".into()),
        view: Some("ops".into()),
        http_user: Some("user".into()),
        http_password: Some("pass".into()),
        header: vec!["X-Test: yes".into()],
        s3_region: Some("us-west-2".into()),
        s3_profile: Some("prod".into()),
        s3_endpoint: Some("https://minio.example".into()),
        ssh_key: Some("/tmp/key".into()),
        ssh_password: Some("ssh-pass".into()),
        ssh_ask_pass: true,
        ..Default::default()
    };

    let auth = args.auth_options();
    assert_eq!(auth.token.as_deref(), Some("token"));
    assert_eq!(auth.view, "ops");
    assert_eq!(auth.http_user.as_deref(), Some("user"));
    assert_eq!(auth.http_password.as_deref(), Some("pass"));
    assert_eq!(auth.headers, vec!["X-Test: yes"]);
    assert_eq!(auth.s3_region.as_deref(), Some("us-west-2"));
    assert_eq!(auth.s3_profile.as_deref(), Some("prod"));
    assert_eq!(auth.s3_endpoint.as_deref(), Some("https://minio.example"));
    assert_eq!(auth.ssh_key.as_deref(), Some("/tmp/key"));
    assert_eq!(auth.ssh_password.as_deref(), Some("ssh-pass"));
    assert!(auth.ssh_ask_pass);
}

#[test]
fn cache_upload_auth_args_merge_config_defaults_and_overrides() {
    let config = RegistryUploadAuthConfig {
        upload_urls: Vec::new(),
        token: Some("config-token".into()),
        view: Some("prod".into()),
        http_user: Some("config-user".into()),
        http_password: Some("config-pass".into()),
        headers: vec!["X-Config: yes".into()],
        s3_region: Some("us-east-1".into()),
        s3_profile: Some("default".into()),
        s3_endpoint: Some("https://config-minio.example".into()),
        ssh_key: Some("/etc/apm/config-key".into()),
        ssh_password: Some("config-ssh-pass".into()),
        ssh_ask_pass: true,
        ..Default::default()
    };
    let args = CacheUploadAuthArgs {
        token: Some("cli-token".into()),
        view: None,
        http_user: None,
        http_password: Some("cli-pass".into()),
        header: vec!["X-Cli: yes".into()],
        s3_region: None,
        s3_profile: Some("cli-profile".into()),
        s3_endpoint: None,
        ssh_key: Some("/tmp/cli-key".into()),
        ssh_password: None,
        ssh_ask_pass: false,
        ..Default::default()
    };

    let auth = args.auth_options_with_config(Some(&config));
    assert_eq!(auth.token.as_deref(), Some("cli-token"));
    assert_eq!(auth.view, "prod");
    assert_eq!(auth.http_user.as_deref(), Some("config-user"));
    assert_eq!(auth.http_password.as_deref(), Some("cli-pass"));
    assert_eq!(auth.headers, vec!["X-Cli: yes"]);
    assert_eq!(auth.s3_region.as_deref(), Some("us-east-1"));
    assert_eq!(auth.s3_profile.as_deref(), Some("cli-profile"));
    assert_eq!(
        auth.s3_endpoint.as_deref(),
        Some("https://config-minio.example")
    );
    assert_eq!(auth.ssh_key.as_deref(), Some("/tmp/cli-key"));
    assert_eq!(auth.ssh_password.as_deref(), Some("config-ssh-pass"));
    assert!(auth.ssh_ask_pass);
}
