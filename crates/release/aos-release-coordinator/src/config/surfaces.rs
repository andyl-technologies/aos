//! Publication surface configuration and transport credential resolution.

use anyhow::{Result, bail};
use aos_release_format::plan::{PlannedSurface, SurfaceKind, SurfaceRole};
use serde::{Deserialize, Serialize};

use crate::credentials::{credential_location, resolve_credential};

/// Environment variable holding a Hub access token for surfaces without
/// `token_credential`.
const TOKEN_ENVIRONMENT: &str = "AOS_TOKEN";

/// Publication surfaces of the registry.
///
/// Production-tier registries require both `staging` and `production`.
/// Testing-tier registries may omit `staging` to publish directly to
/// `production`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredSurfaces {
    /// Optional qualification surface; mandatory for production-tier registries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<SurfaceConfig>,
    /// Consumer-facing surface.
    pub production: SurfaceConfig,
}

/// One publication surface and the credentials used to write it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceConfig {
    /// Hub deployment or static origin.
    pub kind: SurfaceKind,
    /// Hub origin or static upload origin.
    pub origin: String,
    /// Anonymous read-back origin for S3 and SFTP static surfaces.
    #[serde(default)]
    pub readback_origin: Option<String>,
    /// Hub deployment id or static surface identity.
    pub identity: String,
    /// Hub publication receipt keys as `KEY_ID=PATH` (Hub surfaces only).
    #[serde(default)]
    pub receipt_keys: Vec<String>,
    /// Hub access token credential name or absolute path.
    ///
    /// Optional: without it the porcelain uses `AOS_TOKEN`, else the active
    /// `aos hub login` profile for the surface origin (see
    /// [`SurfaceConfig::token`]).
    #[serde(default)]
    pub token_credential: Option<String>,
    /// AWS region for an S3 origin.
    #[serde(default)]
    pub s3_region: Option<String>,
    /// AWS shared-config profile for an S3 origin.
    #[serde(default)]
    pub s3_profile: Option<String>,
    /// Custom endpoint for an S3-compatible origin.
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    /// SSH private key credential name or absolute path for an SFTP origin.
    #[serde(default)]
    pub ssh_key_credential: Option<String>,
    /// SSH password credential name or absolute path for an SFTP origin.
    #[serde(default)]
    pub ssh_password_credential: Option<String>,
    /// Hub schema version bound by `hub-schema` fitness (Hub surfaces only).
    #[serde(default)]
    pub hub_schema: Option<String>,
}

impl SurfaceConfig {
    /// Returns the planned surface this configuration describes for `role`.
    pub fn planned(&self, role: SurfaceRole) -> PlannedSurface {
        PlannedSurface {
            role,
            kind: self.kind,
            origin: self.origin.clone(),
            readback_origin: self.readback_origin.clone(),
            identity: self.identity.clone(),
        }
    }

    /// Requires this configuration to describe exactly the plan's surface.
    ///
    /// Credentials configured for a different origin or identity must never
    /// be presented to the planned surface.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured origin, identity, kind, or read-back
    /// origin differs from the frozen surface.
    pub fn require_matches(&self, planned: &PlannedSurface) -> Result<()> {
        if self.planned(planned.role) != *planned {
            bail!(
                "configured {} surface differs from the frozen plan's surface",
                planned.role
            );
        }
        Ok(())
    }

    /// Resolves the Hub access token the porcelain presents to this surface.
    ///
    /// The order is `token_credential`, then a non-empty `AOS_TOKEN`. `None`
    /// means neither is set: the Hub client then uses the renewable
    /// `aos hub login` profile stored for the surface origin, which must be
    /// the active profile, exactly as the `aos hub` commands resolve it.
    ///
    /// # Errors
    /// Returns an error when the configured credential cannot be read.
    pub fn token(&self) -> Result<Option<String>> {
        let environment = std::env::var(TOKEN_ENVIRONMENT).ok();
        self.token_with_environment(environment.as_deref())
    }

    /// Resolves the Hub access token against an explicit `AOS_TOKEN` value.
    pub(super) fn token_with_environment(
        &self,
        environment: Option<&str>,
    ) -> Result<Option<String>> {
        if let Some(reference) = self.token_credential.as_deref() {
            return resolve_credential(reference).map(Some);
        }
        Ok(environment
            .filter(|token| !token.is_empty())
            .map(str::to_owned))
    }

    /// Resolves static-origin transport credentials.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid credential references or unreadable credentials.
    pub fn auth_options(&self) -> Result<aos_nix_cache::backend::AuthOptions> {
        Ok(aos_nix_cache::backend::AuthOptions {
            s3_region: self.s3_region.clone(),
            s3_profile: self.s3_profile.clone(),
            s3_endpoint: self.s3_endpoint.clone(),
            ssh_key: self
                .ssh_key_credential
                .as_deref()
                .map(credential_path)
                .transpose()?,
            ssh_password: self
                .ssh_password_credential
                .as_deref()
                .map(resolve_credential)
                .transpose()?,
            ..aos_nix_cache::backend::AuthOptions::default()
        })
    }
}

/// Resolves a credential reference to a file path without reading it.
///
/// SSH keys are consumed by path; the same name-or-absolute-path rule as
/// [`resolve_credential`] applies.
fn credential_path(reference: &str) -> Result<String> {
    let path = credential_location(reference)?;
    path.into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("credential path is not UTF-8"))
}
