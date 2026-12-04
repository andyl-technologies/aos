//! Git object signing abstractions, commit identity validation, and tag payload assembly.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::transaction::PreparedRegistryRelease;
use super::verify_surface::{require_sha256, sha256_bytes};

/// Adapts an active local Ed25519 key to the role-bound registry signer API.
pub struct KeyPathRegistryObjectSigner {
    directory: PathBuf,
    key_path: PathBuf,
    key_id: String,
    trusted_key: String,
    registry: String,
}

impl KeyPathRegistryObjectSigner {
    /// Binds a local key to an active registry trust-roster entry.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid key material or an inactive roster identity.
    pub fn new(directory: &Path, registry: &str, key_path: &Path, key_id: &str) -> Result<Self> {
        let trusted_key = format!(
            "{registry}:Ed25519:{}",
            crate::security::public_ed25519_blob(key_path)?
        );
        require_active_signing_key(directory, key_id, &trusted_key)?;
        Ok(Self {
            directory: directory.to_path_buf(),
            key_path: key_path.to_path_buf(),
            key_id: key_id.to_string(),
            trusted_key,
            registry: registry.to_string(),
        })
    }
}

#[async_trait]
impl RegistryObjectSigner for KeyPathRegistryObjectSigner {
    async fn sign_git_object(
        &mut self,
        request: RegistryGitSigningRequest,
    ) -> Result<RegistryGitSignature> {
        require_active_signing_key(&self.directory, &self.key_id, &self.trusted_key)?;
        if request.registry != self.registry
            || sha256_bytes(&request.payload) != request.payload_digest
        {
            bail!("registry signing request payload digest differs");
        }
        semver::Version::parse(&request.release)?;
        require_sha256(&request.plan_digest, "signing plan digest")?;
        let armored_signature =
            crate::security::sign_payload_signature(&self.key_path, "git", &request.payload)?;
        if !aos_registry_client::security::verify_payload_signature(
            &request.payload,
            &armored_signature,
            &self.trusted_key,
            "git",
        )? {
            bail!("local registry signature failed verification");
        }
        Ok(RegistryGitSignature {
            kind: request.kind,
            payload_digest: request.payload_digest.clone(),
            key_id: self.key_id.clone(),
            provider_operation_id: format!("local:{}", request.payload_digest),
            armored_signature,
        })
    }
}


/// Deterministic author and tagger identity frozen for registry finalization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryCommitIdentity {
    /// Human-readable public maintainer identity.
    pub name: String,
    /// Public maintainer email address.
    pub email: String,
    /// Signed commit and tag time as Unix seconds.
    pub unix_seconds: i64,
    /// Signed timezone offset in minutes east of UTC.
    pub offset_minutes: i32,
}

/// Kind of Git object submitted to the registry signing authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryGitObjectKind {
    /// Unsigned canonical commit buffer.
    Commit,
    /// Unsigned annotated release-tag payload.
    Tag,
}

/// Exact payload and release binding passed to a Git signing adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryGitSigningRequest {
    /// Canonical registry identity.
    pub registry: String,
    /// Release version being finalized.
    pub release: String,
    /// Enclosing release-plan identity.
    pub plan_digest: String,
    /// Narrow Git object operation.
    pub kind: RegistryGitObjectKind,
    /// SHA-256 of `payload`.
    pub payload_digest: String,
    /// Exact bytes Git will store before the SSHSIG armor is attached.
    pub payload: Vec<u8>,
}

/// Bound, audited result returned by a Git signing adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryGitSignature {
    /// Kind repeated from the request.
    pub kind: RegistryGitObjectKind,
    /// Payload digest repeated from the request.
    pub payload_digest: String,
    /// Preauthenticated registry-role public key id.
    pub key_id: String,
    /// Stable provider audit operation id.
    pub provider_operation_id: String,
    /// ASCII-armored OpenSSH SSHSIG over the request payload.
    pub armored_signature: String,
}

/// Signs only registry-bound Git commit and release-tag payloads.
#[async_trait]
pub trait RegistryObjectSigner {
    /// Returns a verified SSHSIG response for one exact request.
    ///
    /// Implementations must enforce the registry role, release, plan digest,
    /// provider revision, key id, and anti-replay policy before returning.
    ///
    /// # Errors
    ///
    /// Returns an error when provider policy or cryptographic verification
    /// rejects the request or the provider is unavailable.
    async fn sign_git_object(
        &mut self,
        request: RegistryGitSigningRequest,
    ) -> Result<RegistryGitSignature>;
}


/// Verifies an independently supplied trust line against the committed roster.
///
/// # Errors
///
/// Returns an error when the key id is malformed, missing, revoked, or bound
/// to different public key material in `keys.toml`.
pub fn require_active_signing_key(registry: &Path, key_id: &str, trusted_key: &str) -> Result<()> {
    crate::registry_ops::require_active_registry_key(registry, key_id, trusted_key)
}


impl RegistryCommitIdentity {
    pub(super) fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty()
            || self.name.contains(['\n', '\r', '<', '>'])
            || self.email.trim().is_empty()
            || self.email.contains(['\n', '\r', '<', '>'])
            || !self.email.contains('@')
        {
            bail!("invalid registry commit identity");
        }
        if !(-1439..=1439).contains(&self.offset_minutes) {
            bail!("registry commit timezone offset is out of range");
        }
        Ok(())
    }

    pub(super) fn signature(&self) -> Result<git2::Signature<'static>> {
        self.validate()?;
        git2::Signature::new(
            &self.name,
            &self.email,
            &git2::Time::new(self.unix_seconds, self.offset_minutes),
        )
        .context("building frozen registry commit identity")
    }
}

pub(super) async fn request_signature(
    signer: &mut dyn RegistryObjectSigner,
    prepared: &PreparedRegistryRelease,
    kind: RegistryGitObjectKind,
    payload: Vec<u8>,
) -> Result<RegistryGitSignature> {
    let payload_digest = sha256_bytes(&payload);
    let request = RegistryGitSigningRequest {
        registry: prepared.registry.clone(),
        release: prepared.release.clone(),
        plan_digest: prepared.plan_digest.clone(),
        kind,
        payload_digest: payload_digest.clone(),
        payload,
    };
    let response = signer.sign_git_object(request).await?;
    if response.kind != kind
        || response.payload_digest != payload_digest
        || response.key_id.is_empty()
        || response.provider_operation_id.is_empty()
        || !response
            .armored_signature
            .starts_with("-----BEGIN SSH SIGNATURE-----\n")
        || !response
            .armored_signature
            .ends_with("-----END SSH SIGNATURE-----\n")
    {
        bail!("registry signer returned an unbound or malformed response");
    }
    Ok(response)
}

pub(super) fn build_tag_payload(
    commit: git2::Oid,
    release: &str,
    plan_digest: &str,
    signature: &git2::Signature<'_>,
) -> Vec<u8> {
    let offset = signature.when().offset_minutes();
    let sign = if offset < 0 { '-' } else { '+' };
    let offset = offset.abs();
    format!(
        "object {commit}\ntype commit\ntag {release}\ntagger {} <{}> {} {sign}{:02}{:02}\n\nAOS registry release {release}\nAOS-Release-Plan: {plan_digest}\n",
        signature.name().unwrap_or(""),
        signature.email().unwrap_or(""),
        signature.when().seconds(),
        offset / 60,
        offset % 60,
    )
    .into_bytes()
}

