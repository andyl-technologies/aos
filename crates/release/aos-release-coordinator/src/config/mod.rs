//! Maintainer configuration for the release coordinator.
//!
//! One TOML document (`aos.release.maintainer-config/v1`) describes a single
//! registry's maintainer machine: its work and fitness roots, the public Git
//! identity of registry release commits, both publication surfaces, the
//! external signer and its role keys, TUF trust, the reviewer key, and the
//! alert path. The coordinator's own closure, the native qualification
//! executors, and the bundled release signer are not configured here; they
//! come from the installed [tooling environment](super::tooling). Leaf
//! commands read only the sections they need (for example `step publish`
//! reads a static surface's credentials and the `surface-receipt` signer);
//! the porcelain reads all of it.
//!
//! The file is found at an explicit `--config` path, else `$AOS_RELEASE_CONFIG`,
//! else `/etc/aos-release/maintainer.toml`, else `~/.config/aos/release.toml`.
//!
//! ```toml
//! schema_version = "aos.release.maintainer-config/v1"
//! work_root = "/var/lib/aos-release-coordinator/releases"
//! fitness_root = "/var/lib/aos-release-coordinator/fitness"
//! registry = "andyl/experimental"
//! protected_branch = "master"
//! contributor_authorization = "/etc/aos-release/release-contributor-authorization.json"
//! retention_policy = "/etc/aos-release/release-retention-policy.md"
//! restricted_operator_policy = "/etc/aos-release/restricted-operator-policy.md"
//! trusted_keys = ["release-evidence-v1=/etc/aos-release/keys/release-evidence-v1.pub"]
//!
//! [git]                                    # author and committer of registry release commits and tags
//! name = "AOS Release"
//! email = "release@aos.example"
//!
//! [surfaces.staging]
//! kind = "hub"
//! origin = "https://aos.staging.example"
//! identity = "staging-2026-09"
//! receipt_keys = ["staging-publication-v1=/etc/aos-release/keys/staging-publication-v1.pub"]
//! # Optional: without it, AOS_TOKEN, else the active `aos hub login` profile
//! # for this origin authenticates the porcelain.
//! token_credential = "staging-token"
//!
//! [surfaces.production]
//! kind = "static"
//! origin = "s3://aos-registry/andyl-experimental"
//! readback_origin = "https://cdn.example.org/andyl-experimental"
//! identity = "cdn-2026-09"
//! s3_region = "us-east-1"
//!
//! [signer]
//! # The tooling closure's bundled aos-release-signer reads this file. Name
//! # `executable = "/abs/path"` instead (or as well) for an external provider.
//! config = "/etc/aos-release/signer.json"
//! timeout_seconds = 900
//! provider_revision = "provider-2026-09"   # frozen into every plan's signer roster
//!
//! [signer.roles.registry]
//! key_id = "registry-v1"
//! public_key = "/etc/aos-release/keys/registry-v1.pub"
//! verification_identity = "provider-registry-v1"
//!
//! [signer.roles.release-evidence]
//! threshold = 2
//! keys = [
//!   { key_id = "evidence-1", public_key = "/etc/aos-release/keys/evidence-1.pub", verification_identity = "slot-1" },
//!   { key_id = "evidence-2", public_key = "/etc/aos-release/keys/evidence-2.pub", verification_identity = "slot-2" },
//! ]
//! ```

mod roles;
mod surfaces;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{SurfaceKind, SurfaceRole};
use aos_release_format::registry::{RegistryPolicy, RegistryTier, registry_policy_with_tier};
use aos_release_format::signing::SignerRole;
use serde::{Deserialize, Serialize};

use super::capture;
#[cfg(test)]
use roles::DEFAULT_SIGNER_TIMEOUT_SECONDS;
use roles::{parse_role, role_name};

pub use roles::{ConfiguredRole, RoleConfig, RoleKey, RoleKeys, SignerConfig};
pub use surfaces::{ConfiguredSurfaces, SurfaceConfig};

/// Exact schema identifier of the maintainer configuration.
pub const MAINTAINER_CONFIG: &str = "aos.release.maintainer-config/v1";

/// Environment variable naming an explicit maintainer configuration path.
const CONFIG_ENVIRONMENT: &str = "AOS_RELEASE_CONFIG";

/// System-wide configuration path used when no explicit path is given.
const SYSTEM_CONFIG_PATH: &str = "/etc/aos-release/maintainer.toml";

/// Domain separating the alert-configuration fitness binding.
const ALERT_DOMAIN: &str = "aos.release.alert-config/v1";

/// Threshold signing workflow mode for porcelain release coordination.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningMode {
    /// Invoke the configured signer synchronously for threshold roles on this host.
    #[default]
    Local,
    /// Prepare canonical threshold signing requests and collect independent co-signer shares.
    Multiparty,
}

/// Parsed maintainer configuration for one registry.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaintainerConfig {
    /// Exact schema identifier.
    pub schema_version: String,
    /// Parent of every `<release_id>/` work directory.
    pub work_root: PathBuf,
    /// Maintainer-wide store of signed fitness attestations.
    pub fitness_root: PathBuf,
    /// The single registry this configuration serves.
    pub registry: String,
    /// Explicit pipeline assurance tier (`production` or `testing`).
    ///
    /// Optional for built-in ANDYL registries (`andyl/main`, `andyl/experimental*`),
    /// where a conflicting value is rejected; required for self-hosted
    /// `<org>/<registry>` slugs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_tier: Option<RegistryTier>,
    /// Protected source branch planned releases must build from.
    pub protected_branch: String,
    /// Maintainer branch prefix for overridden hotfix branches (for example `alice/`).
    #[serde(default)]
    pub branch_prefix: Option<String>,
    /// Threshold signing workflow mode (`local` or `multiparty`); defaults to `local`.
    #[serde(default)]
    pub signing_mode: Option<SigningMode>,
    /// Public contributor-authorization summary bound by every plan.
    pub contributor_authorization: PathBuf,
    /// Public retention policy bound by every plan.
    pub retention_policy: PathBuf,
    /// Restricted operator policy whose digest every plan binds.
    pub restricted_operator_policy: PathBuf,
    /// Retained predecessor bundle used for change scope and update cases.
    #[serde(default)]
    pub predecessor_bundle: Option<PathBuf>,
    /// Release-evidence verification keys as `KEY_ID=PATH`.
    #[serde(default)]
    pub trusted_keys: Vec<String>,
    /// Public Git identity of registry release commits and tags.
    pub git: GitIdentity,
    /// Staging and production publication surfaces.
    pub surfaces: ConfiguredSurfaces,
    /// External signer and its per-role keys.
    pub signer: SignerConfig,
    /// TUF root trust.
    #[serde(default)]
    pub tuf: Option<TufConfig>,
    /// Reviewer key used by `aos maintain release review`.
    #[serde(default)]
    pub reviewer: Option<ReviewerConfig>,
    /// Alert delivery path exercised by `alert-delivery` fitness.
    #[serde(default)]
    pub alert: Option<AlertConfig>,
}

/// Public author and committer of registry release commits and tags.
///
/// The identity is published in every registry commit, so it names the
/// maintaining organization rather than a person or machine.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitIdentity {
    /// Author and committer name.
    pub name: String,
    /// Author and committer email address.
    pub email: String,
}

impl GitIdentity {
    /// Rejects identities that Git would reject or could misparse.
    fn validate(&self) -> Result<()> {
        let unsafe_text = |value: &str| {
            value.trim() != value
                || value.is_empty()
                || value
                    .chars()
                    .any(|character| character.is_control() || matches!(character, '<' | '>'))
        };
        if unsafe_text(&self.name) {
            bail!("[git] name must be non-empty text without control characters or angle brackets");
        }
        if unsafe_text(&self.email)
            || self.email.chars().any(char::is_whitespace)
            || !self
                .email
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
        {
            bail!("[git] email must be a single address such as release@example.org");
        }
        Ok(())
    }
}

/// TUF root trust used by timestamp and metadata commands.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TufConfig {
    /// Current signed root envelope.
    pub root: PathBuf,
    /// Independently trusted root keys as `KEY_ID=PATH`.
    pub trusted_root_keys: Vec<String>,
    /// Required trusted root signature count.
    pub trusted_root_threshold: u16,
}

/// Reviewer key used to sign pending decisions.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerConfig {
    /// Release-evidence key id.
    pub key_id: String,
    /// Public key path.
    pub public_key: PathBuf,
}

/// Alert delivery path.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertConfig {
    /// Absolute alert program path.
    pub program: PathBuf,
    /// Delivery destination passed to the program.
    pub destination: String,
}

impl MaintainerConfig {
    /// Loads and validates the configuration from `explicit` or the default search.
    ///
    /// Returns the path actually read beside the parsed configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when configuration discovery, bounded file reading,
    /// TOML decoding, or policy validation fails.
    pub fn load(explicit: Option<&Path>) -> Result<(PathBuf, Self)> {
        Self::load_with_tier(explicit, None)
    }

    /// Loads and validates the configuration, applying an optional CLI
    /// `explicit_tier` before validation so self-hosted configs can omit
    /// `registry_tier` in TOML when `--tier` is passed.
    ///
    /// Fails closed when both the configuration file and `explicit_tier`
    /// specify conflicting tiers, or when `explicit_tier` conflicts with a
    /// built-in `andyl/*` registry's fixed tier.
    ///
    /// # Errors
    ///
    /// Returns an error when configuration discovery, bounded file reading,
    /// TOML decoding, tier consistency checks, or policy validation fails.
    pub fn load_with_tier(
        explicit: Option<&Path>,
        explicit_tier: Option<RegistryTier>,
    ) -> Result<(PathBuf, Self)> {
        let path = match explicit {
            Some(path) => path.to_path_buf(),
            None => default_path()?,
        };
        let bytes = capture::control_file(&path, "maintainer configuration")?;
        let config = Self::parse_with_tier(&bytes, explicit_tier)
            .with_context(|| format!("reading maintainer configuration {}", path.display()))?;
        Ok((path, config))
    }

    /// Parses and validates configuration bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for non-UTF-8 input, malformed TOML, or invalid
    /// configuration schema, registry, surface, or signer policy.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_with_tier(bytes, None)
    }

    /// Parses and validates configuration bytes with an optional CLI tier.
    ///
    /// # Errors
    ///
    /// Returns an error for non-UTF-8 input, malformed TOML, conflicting
    /// configured and explicit tiers, or invalid schema, registry, surface, or
    /// signer policy.
    pub fn parse_with_tier(bytes: &[u8], explicit_tier: Option<RegistryTier>) -> Result<Self> {
        let text = std::str::from_utf8(bytes).context("maintainer configuration is not UTF-8")?;
        let mut config: Self = toml::from_str(text).context("parsing maintainer configuration")?;
        if let Some(cli_tier) = explicit_tier {
            if let Some(configured) = config.registry_tier
                && configured != cli_tier
            {
                bail!(
                    "explicit registry tier '{cli_tier}' conflicts with configured registry_tier '{configured}'"
                );
            }
            config.registry_tier = Some(cli_tier);
        }
        config.validate()?;
        Ok(config)
    }

    /// Validates schema, registry, surfaces, and role key shapes.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema, invalid registry or tier,
    /// malformed Git identity, missing `[surfaces.staging]` on a
    /// production-tier registry, conflicting surface identities, or malformed
    /// signer roles.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != MAINTAINER_CONFIG {
            bail!(
                "unsupported maintainer configuration schema: {}",
                self.schema_version
            );
        }
        let policy = self.registry_policy()?;
        if let Some(prefix) = &self.branch_prefix {
            normalize_branch_prefix(prefix)?;
        }
        self.git.validate()?;
        self.surfaces
            .production
            .planned(SurfaceRole::Production)
            .validate()?;
        match (&self.surfaces.staging, policy.tier()) {
            (Some(staging), _) => {
                staging.planned(SurfaceRole::Staging).validate()?;
                if staging.identity == self.surfaces.production.identity {
                    bail!("staging and production surfaces must have different identities");
                }
            }
            (None, RegistryTier::Testing) => {}
            (None, RegistryTier::Production) => {
                bail!(
                    "production-tier registry {} requires [surfaces.staging] in maintainer configuration",
                    self.registry
                );
            }
        }
        self.signer.validate()?;
        if let (Some(top), Some(nested)) = (self.signing_mode, self.signer.signing_mode)
            && top != nested
        {
            bail!(
                "conflicting signing_mode settings: top-level is {:?} while [signer] is {:?}",
                top,
                nested
            );
        }
        for (name, role) in &self.signer.roles {
            parse_role(name)?;
            role.normalize(name)?;
        }
        Ok(())
    }

    /// Returns the validated registry policy for this configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed registry identity, a conflicting
    /// explicit `registry_tier` on a built-in registry, or a self-hosted
    /// registry without `registry_tier`.
    pub fn registry_policy(&self) -> Result<RegistryPolicy> {
        registry_policy_with_tier(&self.registry, self.registry_tier)
    }

    /// Returns the active threshold signing workflow mode (defaults to [`SigningMode::Local`]).
    #[must_use]
    pub fn effective_signing_mode(&self) -> SigningMode {
        self.signing_mode
            .or(self.signer.signing_mode)
            .unwrap_or(SigningMode::Local)
    }

    /// Returns whether this configuration includes `[surfaces.staging]`.
    #[must_use]
    pub fn has_staging_surface(&self) -> bool {
        self.surfaces.staging.is_some()
    }

    /// Returns every configured publication surface in canonical order
    /// (staging when present, then production).
    #[must_use]
    pub fn configured_surfaces(&self) -> Vec<(SurfaceRole, &SurfaceConfig)> {
        let mut surfaces = Vec::with_capacity(usize::from(self.surfaces.staging.is_some()) + 1);
        if let Some(staging) = &self.surfaces.staging {
            surfaces.push((SurfaceRole::Staging, staging));
        }
        surfaces.push((SurfaceRole::Production, &self.surfaces.production));
        surfaces
    }

    /// Returns the configured surface for `role`.
    ///
    /// # Errors
    ///
    /// Returns an error when `role` is [`SurfaceRole::Staging`] and the
    /// configuration omits `[surfaces.staging]`.
    pub fn surface(&self, role: SurfaceRole) -> Result<&SurfaceConfig> {
        match role {
            SurfaceRole::Staging => self
                .surfaces
                .staging
                .as_ref()
                .context("maintainer configuration has no [surfaces.staging]"),
            SurfaceRole::Production => Ok(&self.surfaces.production),
        }
    }

    /// Returns a clone with `[surfaces.production]` bound to `hub` origin URL.
    ///
    /// Only Hub production surfaces accept a `--hub` origin override; static
    /// production surfaces fail closed.
    ///
    /// # Errors
    ///
    /// Returns an error when `[surfaces.production]` is not a Hub surface, when
    /// `hub` is not a valid bare `https://` Hub origin, or when the resulting
    /// configuration fails validation.
    pub fn with_hub_origin(&self, hub: &str) -> Result<Self> {
        if self.surfaces.production.kind != SurfaceKind::Hub {
            bail!(
                "--hub applies only to a Hub production surface, not {:?}",
                self.surfaces.production.kind
            );
        }
        let origin = normalize_hub_origin(hub)?;
        let mut updated = self.clone();
        updated.surfaces.production.origin = origin;
        updated.validate()?;
        Ok(updated)
    }

    /// Returns the normalized keys of one signer role.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported or absent role, invalid threshold,
    /// or empty or duplicate key identities.
    pub fn role_keys(&self, role: SignerRole) -> Result<RoleKeys> {
        let name = role_name(role)?;
        self.signer
            .roles
            .get(&name)
            .with_context(|| format!("maintainer configuration lacks signer role {name}"))?
            .normalize(&name)
    }

    /// Returns every configured signer role in role-name order.
    ///
    /// The order is stable, so plans frozen from the same configuration carry
    /// identical signer rosters (the `signer-roster` fitness binding).
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported role names or invalid role key policies.
    pub fn signer_roles(&self) -> Result<Vec<ConfiguredRole>> {
        self.signer
            .roles
            .iter()
            .map(|(name, role)| {
                Ok(ConfiguredRole {
                    role: parse_role(name)?,
                    keys: role.normalize(name)?,
                    provider_revision: role
                        .provider_revision
                        .clone()
                        .or_else(|| self.signer.provider_revision.clone()),
                })
            })
            .collect()
    }

    /// Returns the digest bound by `alert-config` fitness, when alerts are configured.
    ///
    /// # Errors
    ///
    /// Returns an error when alert configuration cannot be canonically encoded.
    pub fn alert_config_digest(&self) -> Result<Option<Sha256Digest>> {
        self.alert
            .as_ref()
            .map(|alert| Sha256Digest::of_canonical(ALERT_DOMAIN, alert))
            .transpose()
    }
}

/// Normalizes a CLI or `AOS_HUB` Hub origin URL by trimming whitespace and
/// trailing slashes.
///
/// # Errors
///
/// Returns an error when `raw` is empty after trimming.
pub fn normalize_hub_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("--hub URL cannot be empty");
    }
    Ok(trimmed.to_owned())
}

/// Normalizes and validates a maintainer hotfix branch prefix.
///
/// A valid prefix is one or more non-empty Git ref path segments separated by
/// `/`, normalized with a single trailing `/` (for example `"alice"` and
/// `"alice/"` both become `"alice/"`). Leading slashes, consecutive slashes,
/// relative components, whitespace, control characters, and Git ref
/// metacharacters are rejected.
///
/// # Errors
///
/// Returns an error when `raw` is empty or contains invalid Git ref characters
/// or path segments.
pub fn normalize_branch_prefix(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("branch prefix cannot be empty");
    }
    if raw.starts_with('/') {
        bail!("branch prefix cannot start with '/': {raw:?}");
    }
    if raw.contains("//") {
        bail!("branch prefix cannot contain consecutive slashes: {raw:?}");
    }
    let stripped = raw.strip_suffix('/').unwrap_or(raw);
    if stripped.is_empty() {
        bail!("branch prefix cannot be empty: {raw:?}");
    }
    if stripped.contains("..") || stripped.contains("@{") {
        bail!("branch prefix contains forbidden Git ref sequence: {raw:?}");
    }
    for segment in stripped.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment.starts_with('.')
            || segment.ends_with('.')
            || segment.ends_with(".lock")
        {
            bail!("branch prefix contains an invalid segment {segment:?}");
        }
        if segment.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        }) {
            bail!("branch prefix contains forbidden character in {segment:?}");
        }
    }
    Ok(format!("{stripped}/"))
}

/// Returns the configuration path selected by the environment and defaults.
///
/// # Errors
///
/// Returns an error when no explicit or system configuration is available
/// and the home-directory environment variable is missing.
pub fn default_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os(CONFIG_ENVIRONMENT).filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let system = PathBuf::from(SYSTEM_CONFIG_PATH);
    if system.exists() {
        return Ok(system);
    }
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .context("no maintainer configuration: set --config or AOS_RELEASE_CONFIG")?;
    Ok(PathBuf::from(home).join(".config/aos/release.toml"))
}

#[cfg(test)]
mod tests;
