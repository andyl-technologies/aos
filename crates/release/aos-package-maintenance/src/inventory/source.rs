//! Source slot definitions, cryptographic verification specs, and key validators.
//!
//! Each source slot binds a fixed-output fetcher, structured URL templates,
//! redirect-host allowlist, and optional detached or checksum-manifest
//! cryptographic signature verification policy.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::Component;
use super::url::{UrlSegment, UrlTemplate, validate_url_segment};
use super::validate::{require_strict_strings, validate_repository_path};
use crate::identity::{ComponentId, SourceSlotId, UnitId};

/// Describes one source input whose location and hash may change atomically.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceSlot {
    /// AOS-local fixed-output fetcher kind.
    pub fetcher: SourceFetcher,
    /// Exact evaluated fixed-output derivation identity.
    pub derivation: String,
    /// Structured candidate URL templates in preference order.
    pub url_templates: Vec<UrlTemplate>,
    /// Current SRI hash literal.
    pub hash: String,
    /// Flat-file or recursive content hash semantics.
    pub hash_mode: HashMode,
    /// Complete redirect-host allowlist.
    pub allowed_redirect_hosts: Vec<String>,
    /// Optional upstream cryptographic signature verification specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<SourceVerificationSpec>,
}

impl SourceSlot {
    pub(super) fn validate(
        &self,
        slot_id: &SourceSlotId,
        unit_id: &UnitId,
        component_id: &ComponentId,
        components: &BTreeMap<ComponentId, Component>,
    ) -> Result<()> {
        if self.url_templates.is_empty() {
            bail!("unit {unit_id} component {component_id} source {slot_id} has no URLs");
        }
        if !self.derivation.starts_with("/nix/store/") || !self.derivation.ends_with(".drv") {
            bail!(
                "unit {unit_id} component {component_id} source {slot_id} has invalid derivation identity"
            );
        }
        if !self.hash.starts_with("sha256-") || self.hash.len() > 128 {
            bail!("unit {unit_id} component {component_id} source {slot_id} has invalid SRI hash");
        }
        require_strict_strings(&self.allowed_redirect_hosts, "redirect host", unit_id)?;
        for template in &self.url_templates {
            template.validate(unit_id, component_id, slot_id, components)?;
        }
        if let Some(verification) = &self.verification {
            verification.validate(unit_id, component_id, slot_id, components)?;
        }
        Ok(())
    }
}

/// Selects the detached signature format authenticating a checksum manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManifestSignatureFormat {
    /// OpenSSH SSHSIG signature (`-----BEGIN SSH SIGNATURE-----`).
    Sshsig,
    /// Detached Ed25519 signature (raw 64 bytes, base64, or hex).
    Ed25519,
    /// Detached OpenPGP signature (`.asc`/`.sig`) verified via isolated `gpgv`.
    Openpgp,
}

impl ManifestSignatureFormat {
    /// Validates the authentication fields paired with a `SignedSha256Sums`
    /// specification or rendered plan intent.
    pub(crate) fn validate_manifest_auth(
        self,
        namespace: Option<&str>,
        trusted_keys: &[String],
        keyring_path: Option<&str>,
        unit_id: &UnitId,
    ) -> Result<()> {
        match self {
            Self::Sshsig => {
                let ns = namespace.ok_or_else(|| {
                    anyhow::anyhow!(
                        "unit {unit_id} signed-sha256sums with sshsig requires a namespace"
                    )
                })?;
                validate_sshsig_namespace(ns, unit_id)?;
                validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
                if keyring_path.is_some() {
                    bail!(
                        "unit {unit_id} signed-sha256sums with sshsig cannot declare keyringPath"
                    );
                }
            }
            Self::Ed25519 => {
                if namespace.is_some() || keyring_path.is_some() {
                    bail!(
                        "unit {unit_id} signed-sha256sums with ed25519 cannot declare namespace or keyringPath"
                    );
                }
                validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
            }
            Self::Openpgp => {
                if namespace.is_some() || !trusted_keys.is_empty() {
                    bail!(
                        "unit {unit_id} signed-sha256sums with openpgp cannot declare namespace or trustedKeys"
                    );
                }
                let path = keyring_path.ok_or_else(|| {
                    anyhow::anyhow!(
                        "unit {unit_id} signed-sha256sums with openpgp requires keyringPath"
                    )
                })?;
                validate_keyring_path(path, unit_id)?;
            }
        }
        Ok(())
    }
}

/// Declares upstream cryptographic authenticity verification for one source slot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SourceVerificationSpec {
    /// Verifies a detached OpenSSH SSHSIG signature over exact downloaded source bytes.
    DetachedSshsig {
        /// Ordered HTTPS URL templates for the detached `.sshsig` signature.
        signature_url_templates: Vec<UrlTemplate>,
        /// Required SSHSIG namespace (for example `file` or `release`).
        namespace: String,
        /// Pinned trusted Ed25519 public keys (`ssh-ed25519 <base64>` or `ed25519:<key>`).
        trusted_keys: Vec<String>,
    },
    /// Verifies a detached Ed25519 signature over exact downloaded source bytes.
    DetachedEd25519 {
        /// Ordered HTTPS URL templates for the detached Ed25519 signature.
        signature_url_templates: Vec<UrlTemplate>,
        /// Pinned trusted Ed25519 public keys (`ssh-ed25519 <base64>` or `ed25519:<key>`).
        trusted_keys: Vec<String>,
    },
    /// Verifies a detached OpenPGP signature over exact downloaded source bytes via `gpgv`.
    DetachedOpenpgp {
        /// Ordered HTTPS URL templates for the detached `.asc`/`.sig` signature.
        signature_url_templates: Vec<UrlTemplate>,
        /// Normalized repository-relative path to a pinned OpenPGP public-key file.
        keyring_path: String,
    },
    /// Verifies a signed SHA-256 checksum manifest (`SHA256SUMS`) and checks the source digest.
    SignedSha256Sums {
        /// Ordered HTTPS URL templates for the checksum manifest.
        manifest_url_templates: Vec<UrlTemplate>,
        /// Ordered HTTPS URL templates for the detached manifest signature.
        signature_url_templates: Vec<UrlTemplate>,
        /// Detached signature format authenticating the checksum manifest.
        signature_format: ManifestSignatureFormat,
        /// Required SSHSIG namespace when `signature_format` is `sshsig`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        /// Pinned trusted Ed25519 public keys when `signature_format` is `sshsig` or `ed25519`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        trusted_keys: Vec<String>,
        /// Normalized repository-relative pinned OpenPGP key file when `signature_format` is `openpgp`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyring_path: Option<String>,
        /// Optional explicit manifest entry filename (defaults to source URL basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_name: Option<UrlSegment>,
    },
}

impl SourceVerificationSpec {
    fn validate(
        &self,
        unit_id: &UnitId,
        component_id: &ComponentId,
        slot_id: &SourceSlotId,
        components: &BTreeMap<ComponentId, Component>,
    ) -> Result<()> {
        match self {
            Self::DetachedSshsig {
                signature_url_templates,
                namespace,
                trusted_keys,
            } => {
                validate_template_list(
                    signature_url_templates,
                    "signature URL",
                    unit_id,
                    component_id,
                    slot_id,
                    components,
                )?;
                validate_sshsig_namespace(namespace, unit_id)?;
                validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
            }
            Self::DetachedEd25519 {
                signature_url_templates,
                trusted_keys,
            } => {
                validate_template_list(
                    signature_url_templates,
                    "signature URL",
                    unit_id,
                    component_id,
                    slot_id,
                    components,
                )?;
                validate_trusted_ed25519_keys(trusted_keys, unit_id)?;
            }
            Self::DetachedOpenpgp {
                signature_url_templates,
                keyring_path,
            } => {
                validate_template_list(
                    signature_url_templates,
                    "signature URL",
                    unit_id,
                    component_id,
                    slot_id,
                    components,
                )?;
                validate_keyring_path(keyring_path, unit_id)?;
            }
            Self::SignedSha256Sums {
                manifest_url_templates,
                signature_url_templates,
                signature_format,
                namespace,
                trusted_keys,
                keyring_path,
                artifact_name,
            } => {
                validate_template_list(
                    manifest_url_templates,
                    "manifest URL",
                    unit_id,
                    component_id,
                    slot_id,
                    components,
                )?;
                validate_template_list(
                    signature_url_templates,
                    "signature URL",
                    unit_id,
                    component_id,
                    slot_id,
                    components,
                )?;
                signature_format.validate_manifest_auth(
                    namespace.as_deref(),
                    trusted_keys,
                    keyring_path.as_deref(),
                    unit_id,
                )?;
                if let Some(segment) = artifact_name {
                    validate_url_segment(segment, unit_id, component_id, slot_id, components)?;
                }
            }
        }
        Ok(())
    }
}

fn validate_template_list(
    templates: &[UrlTemplate],
    label: &str,
    unit_id: &UnitId,
    component_id: &ComponentId,
    slot_id: &SourceSlotId,
    components: &BTreeMap<ComponentId, Component>,
) -> Result<()> {
    if templates.is_empty() || templates.len() > 16 {
        bail!(
            "unit {unit_id} component {component_id} source {slot_id} {label} list is empty or oversized"
        );
    }
    for template in templates {
        template.validate(unit_id, component_id, slot_id, components)?;
    }
    Ok(())
}

/// Validates an SSHSIG namespace literal.
///
/// # Errors
///
/// Returns an error when the namespace is empty, oversized, non-ASCII, or
/// contains whitespace or control characters.
pub fn validate_sshsig_namespace(namespace: &str, context: impl std::fmt::Display) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > 128
        || !namespace.is_ascii()
        || namespace
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        bail!("{context} has an invalid SSHSIG namespace");
    }
    Ok(())
}

/// Validates a non-empty list of pinned Ed25519 public keys.
///
/// Accepts OpenSSH public-key lines (`ssh-ed25519 <base64>[ <comment>]`) and
/// raw-key forms (`ed25519:<base64-or-hex>`).
///
/// # Errors
///
/// Returns an error when the list is empty, oversized, duplicated, or contains
/// a malformed key entry.
pub fn validate_trusted_ed25519_keys(
    keys: &[String],
    context: impl std::fmt::Display,
) -> Result<()> {
    if keys.is_empty() || keys.len() > 32 {
        bail!("{context} trustedKeys must contain between 1 and 32 keys");
    }
    let mut seen = BTreeSet::new();
    for key in keys {
        let trimmed = key.trim();
        if trimmed.is_empty()
            || trimmed.len() > 1024
            || trimmed.bytes().any(|byte| byte.is_ascii_control())
        {
            bail!("{context} contains an empty, oversized, or control-character trusted key");
        }
        let valid_prefix = trimmed
            .strip_prefix("ssh-ed25519 ")
            .is_some_and(|rest| !rest.trim().is_empty())
            || trimmed
                .strip_prefix("ed25519:")
                .is_some_and(|rest| !rest.trim().is_empty());
        if !valid_prefix {
            bail!("{context} trusted key must start with `ssh-ed25519 ` or `ed25519:`");
        }
        if !seen.insert(trimmed) {
            bail!("{context} contains a duplicate trusted key");
        }
    }
    Ok(())
}

/// Validates a normalized repository-relative OpenPGP keyring file path.
///
/// # Errors
///
/// Returns an error when the path is empty, absolute, contains traversal
/// segments, or lies outside `pkgs/` and `security/`.
pub fn validate_keyring_path(path: &str, context: impl std::fmt::Display) -> Result<()> {
    if path == "." {
        bail!("{context} keyringPath must reference a file");
    }
    validate_repository_path(path, "verification keyringPath")?;
    if !path.starts_with("pkgs/") && !path.starts_with("security/") {
        bail!("{context} keyringPath must reside under pkgs/ or security/: {path}");
    }
    Ok(())
}

/// Selects the AOS-local source fetcher used by a slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceFetcher {
    /// Fetches one URL as a fixed-output file or archive.
    Fetchurl,
}

/// Selects fixed-output hashing semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashMode {
    /// Hashes exact downloaded bytes.
    Flat,
    /// Hashes a recursively serialized source tree.
    Recursive,
}
