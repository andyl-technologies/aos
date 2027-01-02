//! Signed publication provenance artifacts and append-only transparency records.
//!
//! Publication stores signed DSSE statements and an append-only JSONL log:
//!
//! ```text
//! provenance/<bucket>/<package>/<platform>/<measurement>.intoto.jsonl
//! transparency/package-provenance.jsonl
//!   one signed statement binding per line, chained by entry hash
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_registry_client::provenance::{
    TrustedProvenanceKey, builder_id as provenance_builder_id, digest_map as provenance_digest_map,
    sha256_hex_payload,
};
use aos_registry_client::registry::keys;
use aos_registry_client::registry::mirrors::read_registry_toml;
use aos_registry_client::security::parse_signing_key;
use aos_registry_format::consumer::{
    AttestationMeta, package_name_bucket, validate_package_name, validate_platform_name,
};

use crate::provenance::{ProvenanceSignature, ProvenanceSigner};
use crate::registry_ops::signing::ResolvedSigningKey;
use crate::registry_ops::store_paths::StorePathInfo;
use crate::registry_ops::trust::{derive_trust_key, load_committed_roster, validate_roster_key_id};

pub(super) mod staged;
pub(super) mod statement;
mod transparency_log;

pub(in crate::registry_ops) use transparency_log::{
    PACKAGE_PROVENANCE_TRANSPARENCY_LOG, PackageProvenanceTransparencyLogEntry,
    append_package_provenance_transparency_log, ensure_transparency_bytes_extend_head,
    head_package_provenance_transparency_log, parse_package_provenance_transparency_log,
    read_package_provenance_transparency_log_state,
};
pub(crate) use transparency_log::{
    PackageProvenanceTransparencyLogBody, PackageProvenanceTransparencySource,
    PackageProvenanceTransparencyStatement, PendingTransparencyRecord, TransparencyLogBatch,
};

pub(in crate::registry_ops) const PACKAGE_PROVENANCE_STATEMENT_TYPE: &str =
    "https://in-toto.io/Statement/v1";

pub(in crate::registry_ops) const PACKAGE_PROVENANCE_PREDICATE_TYPE: &str =
    "https://slsa.dev/provenance/v1";

pub(in crate::registry_ops) const PACKAGE_PROVENANCE_BUILD_TYPE: &str =
    "https://andyl.com/aos/apr-publish/v1";

pub(in crate::registry_ops) struct PublishProvenanceArtifact {
    pub(in crate::registry_ops) path: String,
    pub(in crate::registry_ops) jsonl: String,
    pub(in crate::registry_ops) attestation: AttestationMeta,
}

pub(in crate::registry_ops) struct LocalPackageProvenanceSigner {
    pub(in crate::registry_ops) key_id: String,
    pub(in crate::registry_ops) key_path: PathBuf,
    pub(in crate::registry_ops) trusted_key: String,
}

#[async_trait::async_trait]
impl ProvenanceSigner for LocalPackageProvenanceSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn trusted_key_line(&self) -> Option<&str> {
        Some(&self.trusted_key)
    }

    async fn sign_provenance(&self, payload: &[u8]) -> Result<ProvenanceSignature> {
        let armored_signature = crate::security::sign_payload_signature(
            &self.key_path,
            aos_registry_format::provenance::DSSE_SIGNATURE_NAMESPACE,
            payload,
        )?;
        Ok(ProvenanceSignature {
            key_id: self.key_id.clone(),
            provider_operation_id: "local-file-key".to_string(),
            armored_signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::registry_ops) struct StagedPackageProvenanceMeta {
    pub(in crate::registry_ops) path: String,
    pub(in crate::registry_ops) package: String,
    pub(in crate::registry_ops) version: String,
    pub(in crate::registry_ops) platform: String,
    pub(in crate::registry_ops) store_path: String,
    pub(in crate::registry_ops) source_drv: String,
    pub(in crate::registry_ops) source_nar_hash: String,
    pub(in crate::registry_ops) root_digest: String,
    pub(in crate::registry_ops) root_hash: Option<String>,
    pub(in crate::registry_ops) root_hash_sig: Option<String>,
    pub(in crate::registry_ops) provenance: String,
    pub(in crate::registry_ops) measurement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::registry_ops) struct PackageTomlPlatformKey {
    pub(in crate::registry_ops) package: String,
    pub(in crate::registry_ops) version: String,
    pub(in crate::registry_ops) platform: String,
}

pub(in crate::registry_ops) fn resolve_package_provenance_signer(
    dir: &Path,
    registry_name: &str,
    signing_key: Option<&ResolvedSigningKey>,
    key_id: Option<&str>,
) -> Result<LocalPackageProvenanceSigner> {
    let key_id = key_id.context(
        "publishing privileged package provenance requires --key-id so the DSSE builder \
         identity is tied to keys.toml",
    )?;
    validate_roster_key_id(key_id)?;
    let signing_key = signing_key
        .context("publishing privileged package provenance requires a resolved signing key")?;
    let roster = load_committed_roster(dir)?;
    if keys::is_revoked(&roster, key_id) {
        bail!("provenance signing key id '{key_id}' is revoked in keys.toml");
    }
    let active = keys::active_key_by_id(&roster, key_id).ok_or_else(|| {
        anyhow::anyhow!("provenance signing key id '{key_id}' is not active in keys.toml")
    })?;
    let derived = derive_trust_key(registry_name, signing_key.path())?;
    if derived != active.key {
        bail!(
            "provenance signing key id '{key_id}' derives '{derived}', but keys.toml declares '{}'",
            active.key
        );
    }
    Ok(LocalPackageProvenanceSigner {
        key_id: key_id.to_string(),
        key_path: PathBuf::from(signing_key.path()),
        trusted_key: active.key.clone(),
    })
}

pub(crate) fn validate_external_provenance_signer(
    dir: &Path,
    signer: &dyn ProvenanceSigner,
) -> Result<()> {
    let trusted_key = signer
        .trusted_key_line()
        .context("external provenance signer must expose its pinned roster trust line")?;
    require_active_registry_key(dir, signer.key_id(), trusted_key)
}

pub(crate) fn require_active_registry_key(
    dir: &Path,
    key_id: &str,
    trusted_key: &str,
) -> Result<()> {
    validate_roster_key_id(key_id)?;
    let roster = load_committed_roster(dir)?;
    if keys::is_revoked(&roster, key_id) {
        bail!("signing key id '{}' is revoked in keys.toml", key_id);
    }
    let active = keys::active_key_by_id(&roster, key_id)
        .ok_or_else(|| anyhow::anyhow!("signing key id '{}' is not active in keys.toml", key_id))?;
    if trusted_key != active.key {
        bail!(
            "external signing key for '{}' differs from keys.toml",
            key_id
        );
    }
    Ok(())
}

pub(in crate::registry_ops) fn package_provenance_trusted_keys(
    dir: &Path,
) -> Result<(String, Vec<TrustedProvenanceKey>)> {
    let registry_name = read_registry_toml(dir)?
        .map(|config| config.registry.name)
        .context("package provenance DSSE verification requires registry.toml [registry].name")?;
    let roster = load_committed_roster(dir)?;
    if roster.active.is_empty() {
        bail!("package provenance DSSE verification requires at least one active key in keys.toml");
    }
    let mut trusted = Vec::with_capacity(roster.active.len());
    for entry in &roster.active {
        if keys::is_revoked(&roster, &entry.id) {
            bail!(
                "package provenance DSSE key id '{}' is both active and revoked in keys.toml",
                entry.id
            );
        }
        let (entry_registry, _algorithm, _public_key) = parse_signing_key(&entry.key)
            .with_context(|| format!("invalid package provenance DSSE key id '{}'", entry.id))?;
        if entry_registry != registry_name {
            bail!(
                "package provenance DSSE key id '{}' belongs to registry '{}', expected '{}'",
                entry.id,
                entry_registry,
                registry_name
            );
        }
        trusted.push(TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: entry.key.clone(),
            retired_before_sequence: None,
        });
    }
    for entry in &roster.revoked {
        let Some(key) = entry.key.as_ref() else {
            continue;
        };
        let retired_before_sequence = entry.provenance_before_sequence.with_context(|| {
            format!(
                "revoked package provenance DSSE key id '{}' declares key material without provenance-before-sequence",
                entry.id
            )
        })?;
        let (entry_registry, _algorithm, _public_key) =
            parse_signing_key(key).with_context(|| {
                format!(
                    "invalid revoked package provenance DSSE key id '{}'",
                    entry.id
                )
            })?;
        if entry_registry != registry_name {
            bail!(
                "revoked package provenance DSSE key id '{}' belongs to registry '{}', expected '{}'",
                entry.id,
                entry_registry,
                registry_name
            );
        }
        trusted.push(TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: key.clone(),
            retired_before_sequence: Some(retired_before_sequence),
        });
    }
    Ok((registry_name, trusted))
}

pub(in crate::registry_ops) fn publish_provenance_statement(
    registry_name: &str,
    coordinate: crate::registry_ops::PackageCoordinate<'_>,
    info: &StorePathInfo,
    source_info: Option<&StorePathInfo>,
    manifest_digest: &str,
    attestation: &AttestationMeta,
    key_id: &str,
) -> Result<serde_json::Value> {
    let crate::registry_ops::PackageCoordinate {
        name,
        version,
        platform,
    } = coordinate;
    let root_digest = attestation
        .root_digest
        .as_deref()
        .context("package attestation root_digest missing")?;
    let measurement = attestation
        .measurement
        .as_deref()
        .context("package attestation measurement missing")?;
    let provenance = attestation
        .provenance
        .as_deref()
        .context("package attestation provenance missing")?;
    if attestation.root_hash.is_some() != attestation.root_hash_sig.is_some() {
        bail!("package attestation root_hash and root_hash_sig must be declared together");
    }
    let resolved_dependencies = source_info
        .into_iter()
        .map(|source| {
            serde_json::json!({
                "uri": format!("nix:{}", source.path.as_str()),
                "digest": provenance_digest_map(&source.nar_hash),
            })
        })
        .collect::<Vec<_>>();
    let mut external_parameters = serde_json::Map::new();
    external_parameters.insert("package".to_string(), serde_json::json!(name));
    external_parameters.insert("version".to_string(), serde_json::json!(version));
    external_parameters.insert("platform".to_string(), serde_json::json!(platform));
    external_parameters.insert(
        "store_path".to_string(),
        serde_json::json!(info.path.as_str()),
    );
    external_parameters.insert("root_digest".to_string(), serde_json::json!(root_digest));
    if let Some(root_hash) = attestation.root_hash.as_deref() {
        external_parameters.insert("root_hash".to_string(), serde_json::json!(root_hash));
    }
    if let Some(root_hash_sig) = attestation.root_hash_sig.as_deref() {
        external_parameters.insert(
            "root_hash_sig".to_string(),
            serde_json::json!(root_hash_sig),
        );
    }
    external_parameters.insert("provenance".to_string(), serde_json::json!(provenance));

    Ok(serde_json::json!({
        "_type": PACKAGE_PROVENANCE_STATEMENT_TYPE,
        "subject": [
            {
                "name": info.path.as_str(),
                "digest": provenance_digest_map(&info.nar_hash),
            },
            {
                "name": format!("aos:package-runtime-binding:{name}:{version}:{platform}"),
                "digest": provenance_digest_map(manifest_digest),
            },
            {
                "name": format!("aos:package-measurement:{name}:{version}:{platform}"),
                "digest": provenance_digest_map(measurement),
            },
        ],
        "predicateType": PACKAGE_PROVENANCE_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": PACKAGE_PROVENANCE_BUILD_TYPE,
                "externalParameters": external_parameters,
                "internalParameters": {},
                "resolvedDependencies": resolved_dependencies,
            },
            "runDetails": {
                "builder": {
                    "id": provenance_builder_id(registry_name, key_id),
                },
                "metadata": {
                    "invocationId": format!("apr-publish:{name}:{version}:{platform}"),
                },
            },
        },
    }))
}

pub(in crate::registry_ops) fn publish_provenance_ref(
    name: &str,
    platform: &str,
    measurement: &str,
) -> Result<String> {
    validate_package_name(name)?;
    validate_platform_name(platform)?;
    let measurement_hex = sha256_hex_payload(measurement).with_context(|| {
        format!("package measurement must be a sha256 digest with 64 hex characters: {measurement}")
    })?;
    Ok(format!(
        "provenance/{}/{name}/{platform}/{measurement_hex}.intoto.jsonl",
        package_name_bucket(name)
    ))
}

#[cfg(test)]
mod tests;
