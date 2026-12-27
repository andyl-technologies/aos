//! Unit tests for release coordinator maintainer configuration parsing and validation.

use super::*;

const MINIMAL: &str = r#"
schema_version = "aos.release.maintainer-config/v1"
work_root = "/var/lib/aos-release/releases"
fitness_root = "/var/lib/aos-release/fitness"
registry = "andyl/experimental"
protected_branch = "master"
contributor_authorization = "/etc/aos-release/authorization.json"
retention_policy = "/etc/aos-release/retention.md"
restricted_operator_policy = "/etc/aos-release/operator.md"

[git]
name = "AOS Release"
email = "release@aos.example"

[surfaces.staging]
kind = "hub"
origin = "https://aos.staging.example"
identity = "staging-2026-09"

[surfaces.production]
kind = "static"
origin = "s3://registry/andyl-experimental"
readback_origin = "https://cdn.example/andyl-experimental"
identity = "cdn-2026-09"

[signer]
executable = "/etc/aos-release/bin/signer"

[signer.roles.surface-receipt]
key_id = "surface-v1"
public_key = "/etc/aos-release/keys/surface-v1.pub"
verification_identity = "slot-surface"

[signer.roles.release-evidence]
threshold = 2
keys = [
  { key_id = "evidence-1", public_key = "/k/1.pub", verification_identity = "slot-1" },
  { key_id = "evidence-2", public_key = "/k/2.pub", verification_identity = "slot-2" },
]
"#;

#[test]
fn parses_both_role_key_forms() -> Result<()> {
    let config = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    let surface = config.role_keys(SignerRole::SurfaceReceipt)?;
    assert_eq!(surface.threshold, 1);
    assert_eq!(surface.keys[0].key_id, "surface-v1");
    let evidence = config.role_keys(SignerRole::ReleaseEvidence)?;
    assert_eq!(evidence.threshold, 2);
    assert_eq!(evidence.keys.len(), 2);
    assert!(config.role_keys(SignerRole::Registry).is_err());
    assert_eq!(
        config.signer.timeout_seconds,
        DEFAULT_SIGNER_TIMEOUT_SECONDS
    );
    Ok(())
}

#[test]
fn rejects_unknown_fields_roles_and_mixed_key_forms() {
    let unknown = MINIMAL.replace(
        "registry = \"andyl/experimental\"",
        "registry = \"andyl/experimental\"\nextra = 1",
    );
    assert!(MaintainerConfig::parse(unknown.as_bytes()).is_err());

    let role = MINIMAL.replace(
        "signer.roles.surface-receipt",
        "signer.roles.surface-receipts",
    );
    assert!(MaintainerConfig::parse(role.as_bytes()).is_err());

    let mixed = MINIMAL.replace("threshold = 2", "threshold = 2\nkey_id = \"evidence-1\"");
    assert!(MaintainerConfig::parse(mixed.as_bytes()).is_err());

    let excessive = MINIMAL.replace("threshold = 2", "threshold = 3");
    assert!(MaintainerConfig::parse(excessive.as_bytes()).is_err());
}

#[test]
fn requires_a_well_formed_git_identity() -> Result<()> {
    let config = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    assert_eq!(config.git.name, "AOS Release");
    assert_eq!(config.git.email, "release@aos.example");

    let absent = MINIMAL.replace(
        "[git]\nname = \"AOS Release\"\nemail = \"release@aos.example\"\n",
        "",
    );
    assert!(MaintainerConfig::parse(absent.as_bytes()).is_err());

    for (name, email) in [
        ("", "release@aos.example"),
        ("AOS <Release>", "release@aos.example"),
        ("AOS Release", "release"),
        ("AOS Release", "release @aos.example"),
        ("AOS Release", "@aos.example"),
    ] {
        let invalid = MINIMAL.replace(
            "name = \"AOS Release\"\nemail = \"release@aos.example\"",
            &format!("name = \"{name}\"\nemail = \"{email}\""),
        );
        assert!(
            MaintainerConfig::parse(invalid.as_bytes()).is_err(),
            "{name} <{email}> must be rejected"
        );
    }
    Ok(())
}

#[test]
fn surface_configuration_must_match_the_plan() -> Result<()> {
    let config = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    let mut planned = config.surfaces.production.planned(SurfaceRole::Production);
    config.surfaces.production.require_matches(&planned)?;
    planned.identity = "other".to_owned();
    assert!(
        config
            .surfaces
            .production
            .require_matches(&planned)
            .is_err()
    );
    Ok(())
}

#[test]
fn hub_tokens_prefer_the_credential_then_the_environment() -> Result<()> {
    let mut config = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    let staging = config
        .surfaces
        .staging
        .as_mut()
        .context("expected staging surface")?;

    // Neither source: the Hub client falls back to the login profile.
    assert_eq!(staging.token_with_environment(None)?, None);
    assert_eq!(staging.token_with_environment(Some(""))?, None);
    assert_eq!(
        staging.token_with_environment(Some("environment-token"))?,
        Some("environment-token".to_owned())
    );

    let directory = tempfile::tempdir()?;
    let credential = directory.path().join("staging-token");
    std::fs::write(&credential, b"  credential-token\n")?;
    staging.token_credential = Some(credential.display().to_string());
    assert_eq!(
        staging.token_with_environment(Some("environment-token"))?,
        Some("credential-token".to_owned())
    );

    // A configured but unreadable credential fails closed rather than
    // falling through to another source.
    staging.token_credential = Some(directory.path().join("absent").display().to_string());
    assert!(
        staging
            .token_with_environment(Some("environment-token"))
            .is_err()
    );
    Ok(())
}

#[test]
fn fitness_digests_follow_configured_sections() -> Result<()> {
    let mut config = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    assert_eq!(config.alert_config_digest()?, None);
    config.alert = Some(AlertConfig {
        program: PathBuf::from("/etc/aos-release/bin/alert"),
        destination: "oncall@example.org".to_owned(),
    });
    let first = config.alert_config_digest()?;
    config.alert = Some(AlertConfig {
        program: PathBuf::from("/etc/aos-release/bin/alert"),
        destination: "backup@example.org".to_owned(),
    });
    assert_ne!(first, config.alert_config_digest()?);
    Ok(())
}

#[test]
fn an_absent_executable_selects_the_bundled_signer_with_its_configuration() -> Result<()> {
    let bundled = MINIMAL.replace(
        "executable = \"/etc/aos-release/bin/signer\"",
        "config = \"/etc/aos-release/signer.json\"",
    );
    let config = MaintainerConfig::parse(bundled.as_bytes())?;
    assert_eq!(config.signer.executable, None);
    assert_eq!(
        config.signer.config.as_deref(),
        Some(Path::new("/etc/aos-release/signer.json"))
    );

    let relative = MINIMAL.replace(
        "executable = \"/etc/aos-release/bin/signer\"",
        "config = \"signer.json\"",
    );
    assert!(MaintainerConfig::parse(relative.as_bytes()).is_err());
    Ok(())
}

#[test]
fn a_signer_needs_an_executable_or_a_configuration() {
    let neither = MINIMAL.replace("executable = \"/etc/aos-release/bin/signer\"\n", "");
    assert!(MaintainerConfig::parse(neither.as_bytes()).is_err());
}

#[test]
fn an_external_executable_works_with_or_without_a_configuration() -> Result<()> {
    let config = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    assert_eq!(
        config.signer.executable.as_deref(),
        Some(Path::new("/etc/aos-release/bin/signer"))
    );
    assert_eq!(config.signer.config, None);

    let both = MINIMAL.replace(
        "executable = \"/etc/aos-release/bin/signer\"",
        "executable = \"/etc/aos-release/bin/signer\"\nconfig = \"/etc/aos-release/signer.json\"",
    );
    let config = MaintainerConfig::parse(both.as_bytes())?;
    assert!(config.signer.executable.is_some() && config.signer.config.is_some());

    let relative = MINIMAL.replace(
        "executable = \"/etc/aos-release/bin/signer\"",
        "executable = \"bin/signer\"",
    );
    assert!(MaintainerConfig::parse(relative.as_bytes()).is_err());
    Ok(())
}

#[test]
fn rejects_tooling_and_executor_paths() {
    let tooling = MINIMAL.replace(
        "registry = \"andyl/experimental\"",
        "registry = \"andyl/experimental\"\ntooling_closure = \"/nix/store/aaaa-aos\"",
    );
    assert!(MaintainerConfig::parse(tooling.as_bytes()).is_err());

    let executors = format!(
        "{MINIMAL}\n[executors.x86_64-linux]\npath = \"/nix/store/aaaa-executor/bin/run\"\nidentity = \"x\"\n"
    );
    assert!(MaintainerConfig::parse(executors.as_bytes()).is_err());
}

#[test]
fn branch_prefix_normalizes_and_rejects_invalid_ref_prefixes() -> Result<()> {
    assert_eq!(normalize_branch_prefix("alice")?, "alice/");
    assert_eq!(normalize_branch_prefix("alice/")?, "alice/");
    assert_eq!(normalize_branch_prefix("team/alice")?, "team/alice/");
    assert_eq!(normalize_branch_prefix("team/alice/")?, "team/alice/");

    for invalid in [
        "",
        "/",
        "/alice",
        "alice//",
        "alice//bob",
        "../alice",
        "alice/..",
        "alice bob",
        "alice~1",
        "alice:bob",
        "alice.lock",
    ] {
        assert!(
            normalize_branch_prefix(invalid).is_err(),
            "{invalid:?} must be rejected"
        );
    }

    let configured = MINIMAL.replace(
        "protected_branch = \"master\"",
        "protected_branch = \"master\"\nbranch_prefix = \"alice\"",
    );
    let parsed = MaintainerConfig::parse(configured.as_bytes())?;
    assert_eq!(parsed.branch_prefix.as_deref(), Some("alice"));

    let bad_config = MINIMAL.replace(
        "protected_branch = \"master\"",
        "protected_branch = \"master\"\nbranch_prefix = \"/bad\"",
    );
    assert!(MaintainerConfig::parse(bad_config.as_bytes()).is_err());
    Ok(())
}

#[test]
fn signing_mode_defaults_to_local_and_rejects_conflicts() -> Result<()> {
    let default_cfg = MaintainerConfig::parse(MINIMAL.as_bytes())?;
    assert_eq!(default_cfg.effective_signing_mode(), SigningMode::Local);

    let top_mp = MINIMAL.replace(
        "protected_branch = \"master\"",
        "protected_branch = \"master\"\nsigning_mode = \"multiparty\"",
    );
    assert_eq!(
        MaintainerConfig::parse(top_mp.as_bytes())?.effective_signing_mode(),
        SigningMode::Multiparty
    );

    let nested_mp = MINIMAL.replace(
        "executable = \"/etc/aos-release/bin/signer\"",
        "executable = \"/etc/aos-release/bin/signer\"\nsigning_mode = \"multiparty\"",
    );
    assert_eq!(
        MaintainerConfig::parse(nested_mp.as_bytes())?.effective_signing_mode(),
        SigningMode::Multiparty
    );

    let conflicting = top_mp.replace(
        "executable = \"/etc/aos-release/bin/signer\"",
        "executable = \"/etc/aos-release/bin/signer\"\nsigning_mode = \"local\"",
    );
    assert!(MaintainerConfig::parse(conflicting.as_bytes()).is_err());
    Ok(())
}

#[test]
fn testing_tier_allows_single_surface_config_while_production_tier_requires_staging() -> Result<()>
{
    let single_surface = MINIMAL.replace(
        "[surfaces.staging]\nkind = \"hub\"\norigin = \"https://aos.staging.example\"\nidentity = \"staging-2026-09\"\n\n",
        "",
    );
    let parsed = MaintainerConfig::parse(single_surface.as_bytes())?;
    assert!(!parsed.has_staging_surface());
    assert!(parsed.surfaces.staging.is_none());
    assert!(parsed.surface(SurfaceRole::Staging).is_err());
    assert_eq!(
        parsed.surface(SurfaceRole::Production)?.identity,
        "cdn-2026-09"
    );
    assert_eq!(parsed.configured_surfaces().len(), 1);

    // Production-tier built-in `andyl/main` MUST configure [surfaces.staging].
    let prod_missing_staging = single_surface.replace(
        "registry = \"andyl/experimental\"",
        "registry = \"andyl/main\"",
    );
    let error = MaintainerConfig::parse(prod_missing_staging.as_bytes())
        .expect_err("production tier without staging must fail closed")
        .to_string();
    assert!(error.contains("requires [surfaces.staging]"), "{error}");

    // `andyl/main` cannot be downgraded to testing tier via registry_tier.
    let downgraded = single_surface.replace(
        "registry = \"andyl/experimental\"",
        "registry = \"andyl/main\"\nregistry_tier = \"testing\"",
    );
    assert!(MaintainerConfig::parse(downgraded.as_bytes()).is_err());

    // Two-surface production-tier config succeeds and still requires distinct identities.
    let prod_two_surface = MINIMAL.replace(
        "registry = \"andyl/experimental\"",
        "registry = \"andyl/main\"",
    );
    assert!(MaintainerConfig::parse(prod_two_surface.as_bytes()).is_ok());
    let duplicate_ids = prod_two_surface.replace(
        "identity = \"cdn-2026-09\"",
        "identity = \"staging-2026-09\"",
    );
    assert!(MaintainerConfig::parse(duplicate_ids.as_bytes()).is_err());

    // Self-hosted single-Hub testing-tier registry works with explicit registry_tier
    // and supports `--hub` origin overrides (while static production rejects --hub).
    let self_hosted_hub = single_surface
        .replace(
            "registry = \"andyl/experimental\"",
            "registry = \"acme/experimental\"\nregistry_tier = \"testing\"",
        )
        .replace(
            "kind = \"static\"\norigin = \"s3://registry/andyl-experimental\"\nreadback_origin = \"https://cdn.example/andyl-experimental\"\nidentity = \"cdn-2026-09\"",
            "kind = \"hub\"\norigin = \"https://hub.acme.internal\"\nidentity = \"acme-hub-v1\"",
        );
    let hub_cfg = MaintainerConfig::parse(self_hosted_hub.as_bytes())?;
    assert_eq!(hub_cfg.registry_policy()?.tier(), RegistryTier::Testing);
    let overridden = hub_cfg.with_hub_origin("https://hub2.acme.internal/")?;
    assert_eq!(
        overridden.surfaces.production.origin,
        "https://hub2.acme.internal"
    );
    // Static production surface fails closed on with_hub_origin.
    assert!(parsed.with_hub_origin("https://hub.acme.internal").is_err());

    // Self-hosted registry without registry_tier fails closed, unless --tier supplies it.
    let missing_tier = self_hosted_hub.replace("registry_tier = \"testing\"\n", "");
    assert!(MaintainerConfig::parse(missing_tier.as_bytes()).is_err());
    let supplied_via_cli =
        MaintainerConfig::parse_with_tier(missing_tier.as_bytes(), Some(RegistryTier::Testing))?;
    assert_eq!(
        supplied_via_cli.registry_policy()?.tier(),
        RegistryTier::Testing
    );
    // Conflicting CLI --tier against TOML registry_tier fails closed.
    assert!(
        MaintainerConfig::parse_with_tier(
            self_hosted_hub.as_bytes(),
            Some(RegistryTier::Production)
        )
        .is_err()
    );
    // CLI --tier can never downgrade built-in andyl/main.
    assert!(
        MaintainerConfig::parse_with_tier(prod_two_surface.as_bytes(), Some(RegistryTier::Testing))
            .is_err()
    );

    // Self-hosted production-tier registry without staging fails closed.
    let self_hosted_prod_no_staging = self_hosted_hub.replace(
        "registry_tier = \"testing\"",
        "registry_tier = \"production\"",
    );
    assert!(MaintainerConfig::parse(self_hosted_prod_no_staging.as_bytes()).is_err());
    Ok(())
}
