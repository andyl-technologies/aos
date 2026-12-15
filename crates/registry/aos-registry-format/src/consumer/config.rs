//! Consumer and producer registry source configuration schemas (`registries.d/*.toml`).

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::manifest::CacheEntry;
use crate::url_scheme::has_url_scheme_prefix;

use super::state::{RegistryState, TrackingMode, Transport};
use super::validate::{
    validate_branch_name, validate_channel_name, validate_commit_hash, validate_git_ref_name,
};

/// Default retention for producer-side static-cache staging.
pub const DEFAULT_REGISTRY_CACHE_MAX_AGE_DAYS: u64 = 30;

/// Parsed configuration for a single registry source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryConfig {
    /// Registry name; also names the config file, clone directory, and
    /// metadata cache directory.
    pub name: String,
    /// Registry URL; its scheme selects the [`Transport`].
    pub url: String,
    /// Resolution priority — higher wins when several registries provide the
    /// same package (default 500).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Whether this registry participates in resolution and updates
    /// (default true).
    #[serde(default = "aos_core::serde_helpers::default_true")]
    pub enabled: bool,
    /// Exact commit hash to pin to (mutually exclusive with branch/tag/version).
    #[serde(default)]
    pub commit: Option<String>,
    /// Branch name to track HEAD of (mutually exclusive with commit/tag/version).
    #[serde(default)]
    pub branch: Option<String>,
    /// Rollout channel to track via the channel partition overlay.
    #[serde(default)]
    pub channel: Option<String>,
    /// Exact tag name to pin to (mutually exclusive with commit/branch/version).
    #[serde(default)]
    pub tag: Option<String>,
    /// Semver version constraint on tags (mutually exclusive with commit/branch/tag).
    #[serde(default)]
    pub version: Option<String>,
    /// Legacy alias: old `pin` field is treated as `tag` for backward compatibility.
    #[serde(default)]
    pub pin: Option<String>,
    /// Maximum age, in seconds, since the last successful channel sync before a
    /// failed refresh is treated as stale. Defaults to 14 days for channels.
    #[serde(default)]
    pub max_staleness_seconds: Option<u64>,
    /// Client-side binary cache override/supplement entries. These are merged
    /// with the committed root registry.toml caches, then sorted by priority.
    #[serde(default)]
    pub caches: Vec<CacheEntry>,
    /// Producer-side internal cache staging policy.
    #[serde(default)]
    pub cache: RegistryCacheConfig,
    /// Producer-side defaults for `apr cache generate --upload-url` backend auth.
    #[serde(default)]
    pub upload_auth: Option<RegistryUploadAuthConfig>,
    /// Producer-side local signing-key sources keyed by committed keys.toml id.
    #[serde(default)]
    pub signing_keys: BTreeMap<String, SigningKeySource>,
    /// Signature-verification policy (`[registry.signing]`). Absent means
    /// verification is required — see [`SigningConfig`].
    #[serde(default)]
    pub signing: Option<SigningConfig>,
}

/// How to obtain a producer-side private signing key for a `keys.toml` id.
///
/// Configured as the value of an entry in `[registry.signing_keys]`. Three
/// forms are accepted:
///
/// ```toml
/// [registry.signing_keys]
/// alice = "/run/secrets/alice"                 # bare string: a key file path
/// bob   = { path = "/run/secrets/bob" }        # explicit path
/// carol = { command = "pass show apm/carol" }  # run a command for the key
/// ```
///
/// A command source is run via `sh -c` and must print the unencrypted
/// OpenSSH private key to stdout. The key is materialized just-in-time into
/// a private temporary file for the duration of a single signature and is
/// never persisted by the tool, so the key can live exclusively in a secrets
/// manager. The command runs with the invoking user's `PATH` (stashed in
/// `AOS_HOST_PATH` by the `aos`/`apm`/`apr` wrappers), not the tool's
/// hermetic `PATH`, so host-installed secret-manager CLIs resolve normally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SigningKeySource {
    /// A bare path string to an on-disk private key file.
    Path(String),
    /// A table selecting either a `path` or a `command`.
    Spec(SigningKeySpec),
}

/// The table form of a [`SigningKeySource`].
///
/// Exactly one of `path` or `command` must be set; the resolver rejects an
/// entry that sets both or neither.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeySpec {
    /// Path to an on-disk private key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Command, run via `sh -c`, whose stdout is the private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

impl SigningKeySource {
    /// The configured key file path, if this is a path source.
    ///
    /// Returns the inner string for the bare-string form and the `path`
    /// field for the table form (`None` for a command source).
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::Path(path) => Some(path.as_str()),
            Self::Spec(spec) => spec.path.as_deref(),
        }
    }

    /// The configured key command, if this is a command source.
    pub fn command(&self) -> Option<&str> {
        match self {
            Self::Path(_) => None,
            Self::Spec(spec) => spec.command.as_deref(),
        }
    }
}

/// Serde default for [`RegistryConfig::priority`].
fn default_priority() -> u32 {
    500
}

/// Producer-side internal static-cache staging policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryCacheConfig {
    /// Number of days to retain unused staged narinfo/NAR pairs. When unset,
    /// `apr cache gc` and automatic successful-run GC use 30 days.
    #[serde(default)]
    pub max_age_days: Option<u64>,
}

impl RegistryCacheConfig {
    /// Returns the configured retention period, defaulting to 30 days.
    pub fn max_age_days(&self) -> u64 {
        self.max_age_days
            .unwrap_or(DEFAULT_REGISTRY_CACHE_MAX_AGE_DAYS)
    }
}

/// Signing configuration embedded in a registry config.
///
/// Signature verification is fail-closed: a registry config *without* a
/// `[registry.signing]` section behaves as `required = true`. Writing an
/// explicit `required = false` is the only way to opt a registry out of
/// verification (intended for local development fixtures).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningConfig {
    /// Whether signature verification is enforced for this registry
    /// (default true; see the fail-closed note above).
    #[serde(default = "aos_core::serde_helpers::default_true")]
    pub required: bool,
    /// Bootstrap trust anchor in `"name:Ed25519:base64key"` format.
    ///
    /// This key seeds the trusted set on first contact, before the
    /// registry's committed `keys.toml` roster has been verified and
    /// pinned. Once roster keys are pinned into `trusted-keys.d`, the
    /// roster — not this field — is the authoritative trusted-key set.
    #[serde(default)]
    pub public_key: Option<String>,
    /// Provenance key ids authorized by the operator to introduce or replace
    /// shared-root ownership claims.
    ///
    /// An authenticated package signed by any other roster key may still be
    /// installed when it owns no shared roots. Root ownership is privileged
    /// and fails closed when this allowlist is empty.
    #[serde(default)]
    pub root_owner_signers: Vec<String>,
}

/// Producer-side defaults for registry uploads: destinations and backend
/// authentication.
///
/// This is read from `[registry.upload_auth]` in `registries.d/<name>.toml`
/// and written by `apr origin config`. CLI flags and their env bindings
/// override these defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryUploadAuthConfig {
    /// Exact Hub metadata origin for selected registry publication destinations.
    #[serde(default)]
    pub hub_origin: Option<String>,
    /// Explicit Hub registry selector; never inferred from a delivery URL.
    #[serde(default)]
    pub hub_registry: Option<String>,
    /// Explicit direct-provider reachability/public-CA policy file.
    #[serde(default)]
    pub direct_provider_policy: Option<std::path::PathBuf>,
    /// Optional exact owner-private direct retry journal file.
    #[serde(default)]
    pub direct_upload_journal: Option<std::path::PathBuf>,
    /// Default upload destinations (`file://`, `s3://`, `sftp://`,
    /// `http://`), used by `apr origin upload`, `apr cache generate`, and
    /// `apr release` when no `--upload-url` flag is given.
    #[serde(default)]
    pub upload_urls: Vec<String>,
    /// AOS provisioning token for AOS cache backends.
    #[serde(default)]
    pub token: Option<String>,
    /// AOS cache view name (defaults to `"default"` when unset).
    #[serde(default)]
    pub view: Option<String>,
    /// Basic-auth username for generic HTTP backends.
    #[serde(default)]
    pub http_user: Option<String>,
    /// Basic-auth password for generic HTTP backends.
    #[serde(default)]
    pub http_password: Option<String>,
    /// Extra HTTP headers, each as a full `"Name: value"` string.
    #[serde(default)]
    pub headers: Vec<String>,
    /// AWS region for S3 backends.
    #[serde(default)]
    pub s3_region: Option<String>,
    /// AWS credentials profile name for S3 backends.
    #[serde(default)]
    pub s3_profile: Option<String>,
    /// Custom S3-compatible endpoint (MinIO, B2, ...).
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    /// Path to an SSH private key for SFTP backends.
    #[serde(default)]
    pub ssh_key: Option<String>,
    /// SSH password for SFTP backends.
    #[serde(default)]
    pub ssh_password: Option<String>,
    /// Prompt for the SSH password interactively.
    #[serde(default)]
    pub ssh_ask_pass: bool,
}

impl RegistryConfig {
    /// Determine the transport from the URL scheme.
    ///
    /// Returns `Git` for `git://`, `git+https://`, or `git+ssh://` URLs.
    /// Returns `Http` for all other URLs (including `https://` and
    /// `http://`). Bare scheme-only URLs (e.g. `https://` with no host)
    /// are not rejected here.
    pub fn transport(&self) -> Transport {
        if has_url_scheme_prefix(&self.url, "git://")
            || has_url_scheme_prefix(&self.url, "git+https://")
            || has_url_scheme_prefix(&self.url, "git+ssh://")
        {
            Transport::Git
        } else {
            Transport::Http
        }
    }

    /// Resolve the tracking mode from the config fields.
    ///
    /// Validates that at most one of `commit`, `branch`, `channel`, `tag`, `version`
    /// (and legacy `pin`) is set.  The legacy `pin` field is treated as
    /// `tag` for backward compatibility.
    ///
    /// # Errors
    ///
    /// Returns an error when more than one tracking field is set, when a
    /// branch, channel, tag, or legacy pin is not safe to use as a Git ref,
    /// or when `version` is not a valid semver constraint.
    pub fn tracking_mode(&self) -> Result<TrackingMode> {
        let effective_tag = self.tag.clone().or_else(|| self.pin.clone());

        let mut count = 0u32;
        if self.commit.is_some() {
            count += 1;
        }
        if self.branch.is_some() {
            count += 1;
        }
        if self.channel.is_some() {
            count += 1;
        }
        if effective_tag.is_some() {
            count += 1;
        }
        if self.version.is_some() {
            count += 1;
        }

        if count > 1 {
            bail!(
                "registry '{}': only one of commit, branch, channel, tag, version \
                 may be set (found {})",
                self.name,
                count,
            );
        }

        if let Some(ref hash) = self.commit {
            validate_commit_hash(hash)
                .with_context(|| format!("registry '{}': invalid commit tracking", self.name))?;
            return Ok(TrackingMode::Commit(hash.clone()));
        }
        if let Some(ref branch) = self.branch {
            validate_branch_name(branch)
                .with_context(|| format!("registry '{}': invalid branch tracking", self.name))?;
            return Ok(TrackingMode::Branch(branch.clone()));
        }
        if let Some(ref channel) = self.channel {
            validate_channel_name(channel)
                .with_context(|| format!("registry '{}': invalid channel tracking", self.name))?;
            return Ok(TrackingMode::Channel(channel.clone()));
        }
        if let Some(ref tag) = effective_tag {
            validate_git_ref_name(tag)
                .with_context(|| format!("registry '{}': invalid tag tracking", self.name))?;
            return Ok(TrackingMode::Tag(tag.clone()));
        }
        if let Some(ref constraint) = self.version {
            let req = semver::VersionReq::parse(constraint).map_err(|e| {
                anyhow::anyhow!(
                    "registry '{}': invalid version constraint '{}': {}",
                    self.name,
                    constraint,
                    e,
                )
            })?;
            return Ok(TrackingMode::Version(req));
        }

        Ok(TrackingMode::Default)
    }
}

/// Top-level structure of a `registries.d/*.toml` file.
#[derive(Debug, Deserialize)]
pub struct RegistryFile {
    /// The `[registry]` table.
    pub registry: RegistryFileInner,
}

/// The `[registry]` table of a `registries.d/*.toml` file.
///
/// Field for field this mirrors [`RegistryConfig`] (see that type for the
/// per-field semantics), plus the optional `[registry.state]` table that
/// `apm update` appends — config loading splits the two apart.
#[derive(Debug, Deserialize)]
pub struct RegistryFileInner {
    /// Registry name. Optional because a registry's identity is its config
    /// file name (`<stem>.toml`): the loader defaults `name` to the stem and,
    /// when this field is present, requires it to match. A minimal `/var`
    /// overlay (a `[registry.state]` or `enabled` delta on a seeded registry)
    /// carries no `name`.
    #[serde(default)]
    pub name: Option<String>,
    /// Registry URL. Optional at the schema level so the loader can merge
    /// layered fragments before validation: a pure `/var` overlay omits it and
    /// inherits the seed's `url`, while a merged result that still lacks a
    /// `url` is an orphaned delta the loader drops (see the native configuration loader).
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: u32,
    #[serde(default = "aos_core::serde_helpers::default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// Legacy field: treated as `tag` for backward compatibility.
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub max_staleness_seconds: Option<u64>,
    #[serde(default)]
    pub caches: Vec<CacheEntry>,
    #[serde(default)]
    pub cache: RegistryCacheConfig,
    #[serde(default)]
    pub upload_auth: Option<RegistryUploadAuthConfig>,
    #[serde(default)]
    pub signing_keys: BTreeMap<String, SigningKeySource>,
    #[serde(default)]
    pub signing: Option<SigningConfig>,
    /// Mutable sync state appended by `apm update` (not user-edited).
    #[serde(default)]
    pub state: Option<RegistryState>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> RegistryConfig {
        RegistryConfig {
            name: "official".to_string(),
            url: "https://registry.aos.dev/official".to_string(),
            priority: 500,
            enabled: true,
            commit: None,
            branch: None,
            channel: None,
            tag: None,
            version: None,
            pin: None,
            max_staleness_seconds: None,
            caches: Vec::new(),
            cache: RegistryCacheConfig::default(),
            upload_auth: None,
            signing_keys: BTreeMap::new(),
            signing: None,
        }
    }

    #[test]
    fn registry_config_rejects_conflicting_tracking_modes() {
        let mut cfg = base_config();
        cfg.branch = Some("main".to_string());
        cfg.channel = Some("stable".to_string());
        assert!(cfg.tracking_mode().is_err());

        let mut cfg2 = base_config();
        cfg2.commit = Some("a".repeat(40));
        cfg2.pin = Some("1.0.0".to_string());
        assert!(cfg2.tracking_mode().is_err());

        let mut cfg3 = base_config();
        cfg3.tag = Some("1.0.0".to_string());
        cfg3.version = Some("^1.0".to_string());
        assert!(cfg3.tracking_mode().is_err());
    }

    #[test]
    fn registry_config_resolves_valid_and_rejects_invalid_tracking_values() {
        let cfg = base_config();
        assert_eq!(cfg.tracking_mode().unwrap(), TrackingMode::Default);

        // Legacy pin falls back to tag.
        let mut legacy = base_config();
        legacy.pin = Some("2026.06.1".to_string());
        assert_eq!(
            legacy.tracking_mode().unwrap(),
            TrackingMode::Tag("2026.06.1".to_string())
        );

        // Invalid commit length.
        let mut bad_commit = base_config();
        bad_commit.commit = Some("deadbeef".to_string());
        assert!(bad_commit.tracking_mode().is_err());

        // Invalid channel with slash.
        let mut bad_channel = base_config();
        bad_channel.channel = Some("a/b".to_string());
        assert!(bad_channel.tracking_mode().is_err());

        // Invalid semver constraint.
        let mut bad_version = base_config();
        bad_version.version = Some("not-a-semver".to_string());
        assert!(bad_version.tracking_mode().is_err());
    }

    #[test]
    fn registry_config_detects_transport_from_scheme() {
        let mut cfg = base_config();
        assert_eq!(cfg.transport(), Transport::Http);

        for git_url in [
            "git://example.test/reg.git",
            "git+https://example.test/reg.git",
            "git+ssh://git@example.test/reg.git",
            "GIT://example.test/reg.git",
            "GIT+HTTPS://example.test/reg.git",
            "Git+Ssh://git@example.test/reg.git",
        ] {
            cfg.url = git_url.to_string();
            assert_eq!(cfg.transport(), Transport::Git, "{git_url}");
        }
    }
}
