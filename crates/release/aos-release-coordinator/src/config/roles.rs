//! Signer configuration, per-role key rosters, and role spelling helpers.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::signing::SignerRole;
use serde::{Deserialize, Serialize};

use super::SigningMode;

/// Default bound on one external signer invocation.
pub(super) const DEFAULT_SIGNER_TIMEOUT_SECONDS: u64 = 900;

/// Signer executable, its configuration, and role keys.
///
/// At least one of `executable` and `config` is present. Without
/// `executable` the coordinator signs through the `aos-release-signer`
/// bundled in its own tooling closure, which needs `config`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignerConfig {
    /// Absolute path of an external signer executable; absent selects the
    /// tooling closure's bundled signer.
    #[serde(default)]
    pub executable: Option<PathBuf>,
    /// Absolute path of the signer's own configuration, handed to the
    /// signer as `AOS_RELEASE_SIGNER_CONFIG`; required for the bundled
    /// signer.
    #[serde(default)]
    pub config: Option<PathBuf>,
    /// Maximum duration of one signer invocation.
    #[serde(default = "default_signer_timeout")]
    pub timeout_seconds: u64,
    /// Provider policy revision frozen into every role that names none.
    #[serde(default)]
    pub provider_revision: Option<String>,
    /// Threshold signing workflow mode (`local` or `multiparty`) scoped to `[signer]`.
    #[serde(default)]
    pub signing_mode: Option<SigningMode>,
    /// Role keys keyed by the role's public spelling, such as `surface-receipt`.
    #[serde(default)]
    pub roles: BTreeMap<String, RoleConfig>,
}

impl SignerConfig {
    /// Returns the bounded signer invocation timeout.
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds)
    }

    /// Validates the executable, configuration, and timeout without touching
    /// the filesystem; the files are inspected when a signing step resolves
    /// its signer.
    pub(super) fn validate(&self) -> Result<()> {
        match (&self.executable, &self.config) {
            (None, None) => bail!(
                "[signer] needs `config` for the bundled release signer or \
                 `executable` for an external signer"
            ),
            (Some(executable), _) if !executable.is_absolute() => {
                bail!("signer executable path must be absolute")
            }
            (_, Some(config)) if !config.is_absolute() => {
                bail!("signer configuration path must be absolute")
            }
            _ => {}
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > 15 * 60 {
            bail!("signer timeout must be within 1..=900 seconds");
        }
        Ok(())
    }
}

/// Keys of one signer role: the single-key shorthand or a key list.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// Single-key shorthand: key id.
    #[serde(default)]
    pub key_id: Option<String>,
    /// Single-key shorthand: public key path.
    #[serde(default)]
    pub public_key: Option<PathBuf>,
    /// Single-key shorthand: provider verification identity.
    #[serde(default)]
    pub verification_identity: Option<String>,
    /// Explicit key list.
    #[serde(default)]
    pub keys: Vec<RoleKey>,
    /// Signatures required from the list; defaults to one.
    #[serde(default)]
    pub threshold: Option<u16>,
    /// Provider policy revision for this role; defaults to `[signer]`'s.
    #[serde(default)]
    pub provider_revision: Option<String>,
}

/// One configured signer key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoleKey {
    /// Public key id named by plan signer policies.
    pub key_id: String,
    /// Path of the public key or trust line.
    pub public_key: PathBuf,
    /// Independently pinned provider verification identity.
    pub verification_identity: String,
}

/// Normalized keys and threshold of one role.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleKeys {
    /// Configured keys in declaration order.
    pub keys: Vec<RoleKey>,
    /// Number of distinct signatures required.
    pub threshold: u16,
}

impl RoleConfig {
    /// Normalizes the shorthand or list form into keys and a threshold.
    pub(super) fn normalize(&self, role: &str) -> Result<RoleKeys> {
        let shorthand = [
            self.key_id.is_some(),
            self.public_key.is_some(),
            self.verification_identity.is_some(),
        ];
        let keys = match (shorthand, self.keys.is_empty()) {
            ([true, true, true], true) => vec![RoleKey {
                key_id: self.key_id.clone().unwrap_or_default(),
                public_key: self.public_key.clone().unwrap_or_default(),
                verification_identity: self.verification_identity.clone().unwrap_or_default(),
            }],
            ([false, false, false], false) => self.keys.clone(),
            _ => bail!(
                "signer role {role} must use either key_id/public_key/verification_identity or keys"
            ),
        };
        let threshold = self.threshold.unwrap_or(1);
        if threshold == 0 || usize::from(threshold) > keys.len() {
            bail!(
                "signer role {role} threshold must be within 1..={}",
                keys.len()
            );
        }
        let mut ids: Vec<_> = keys.iter().map(|key| key.key_id.as_str()).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) || ids.iter().any(|id| id.is_empty()) {
            bail!("signer role {role} has an empty or duplicate key id");
        }
        Ok(RoleKeys { keys, threshold })
    }
}

/// One configured signer role with its normalized keys and provider revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfiguredRole {
    /// Signer role.
    pub role: SignerRole,
    /// Normalized keys and threshold.
    pub keys: RoleKeys,
    /// Provider policy revision frozen into plans, when configured.
    pub provider_revision: Option<String>,
}

/// Parses a role's public spelling, such as `surface-receipt`.
pub(super) fn parse_role(name: &str) -> Result<SignerRole> {
    serde_json::from_value(serde_json::Value::String(name.to_owned()))
        .with_context(|| format!("unknown signer role {name}"))
}

/// Returns a role's public spelling.
pub(super) fn role_name(role: SignerRole) -> Result<String> {
    match serde_json::to_value(role)? {
        serde_json::Value::String(name) => Ok(name),
        _ => bail!("signer role does not serialize as a string"),
    }
}

const fn default_signer_timeout() -> u64 {
    DEFAULT_SIGNER_TIMEOUT_SECONDS
}
