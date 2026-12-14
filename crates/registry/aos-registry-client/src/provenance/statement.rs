//! DSSE envelope and in-toto/SLSA package provenance statement verification.

use std::collections::{BTreeMap, HashSet};
#[cfg(test)]
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_nar::cache::normalize_sha256_nix32;
#[cfg(test)]
use aos_registry_format::provenance::DsseSignature;
use aos_registry_format::provenance::{
    DSSE_PAYLOAD_TYPE, DSSE_SIGNATURE_NAMESPACE, DsseEnvelope, dsse_pae,
};
use serde::Deserialize;

use crate::security;
use crate::types::PackageMeta;

use super::{ensure_eq, ensure_optional_eq, trusted_provenance_keys_by_id};

pub(super) const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub(super) const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
pub(super) const BUILD_TYPE: &str = "https://andyl.com/aos/apr-publish/v1";

/// A trusted key that may verify package provenance DSSE envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProvenanceKey {
    /// Stable key id from the committed registry `keys.toml` roster.
    pub key_id: String,
    /// Public key in `registry:Ed25519:<base64>` trust-line form.
    pub key: String,
    /// First transparency sequence that must not trust this key, if retired.
    pub retired_before_sequence: Option<u64>,
}

/// Returns an in-toto digest map for an AOS/Nix digest string.
pub fn digest_map(digest: &str) -> serde_json::Value {
    if let Some(hex) = sha256_hex_payload(digest) {
        serde_json::json!({ "sha256": hex })
    } else {
        serde_json::json!({ "nix:narHash": digest })
    }
}

/// Extracts a lowercase 64-character SHA-256 hex payload from a digest string.
pub fn sha256_hex_payload(digest: &str) -> Option<String> {
    let payload = digest
        .strip_prefix("sha256:")
        .or_else(|| digest.strip_prefix("sha256-"))
        .unwrap_or(digest);
    let normalized = payload.to_ascii_lowercase();
    aos_core::digest::is_lower_hex_len(&normalized, 64).then_some(normalized)
}

/// Return the builder identity URI for a registry provenance key.
pub fn builder_id(registry_name: &str, key_id: &str) -> String {
    format!("https://andyl.com/aos/builders/{registry_name}/{key_id}")
}

/// Sign an in-toto/SLSA statement as a single-line DSSE JSONL envelope.
///
/// # Errors
///
/// Returns an error when the statement cannot be serialized, the key id is
/// empty, the DSSE payload cannot be signed, or the envelope cannot be
/// serialized.
#[cfg(test)]
pub(super) fn sign_statement_dsse_jsonl(
    statement: &serde_json::Value,
    key_id: &str,
    key_path: &Path,
) -> Result<String> {
    if key_id.is_empty() {
        bail!("package provenance DSSE key id cannot be empty");
    }
    let payload =
        serde_json::to_vec(statement).context("serializing package provenance statement")?;
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &payload);
    let signature = security::sign_payload_signature(key_path, DSSE_SIGNATURE_NAMESPACE, &pae)
        .with_context(|| format!("signing package provenance DSSE envelope with '{key_id}'"))?;
    let envelope = DsseEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE.to_string(),
        payload: aos_core::encoding::encode_base64(&payload),
        signatures: vec![DsseSignature {
            key_id: key_id.to_string(),
            sig: aos_core::encoding::encode_base64(signature.as_bytes()),
        }],
    };
    let mut jsonl =
        serde_json::to_string(&envelope).context("serializing package provenance DSSE envelope")?;
    jsonl.push('\n');
    Ok(jsonl)
}

/// Decode and verify a DSSE-wrapped in-toto/SLSA statement.
///
/// Returns the decoded statement value and the roster key id whose signature
/// verified the envelope.
///
/// # Errors
///
/// Returns an error when the JSONL does not contain exactly one DSSE envelope,
/// the payload type is unsupported, the payload/signature encodings are invalid,
/// or no signature verifies against a trusted provenance key.
pub fn verify_statement_dsse_jsonl(
    jsonl: &str,
    trusted_keys: &[TrustedProvenanceKey],
) -> Result<(serde_json::Value, String)> {
    let envelope = parse_single_dsse_envelope(jsonl)?;
    if envelope.payload_type != DSSE_PAYLOAD_TYPE {
        bail!(
            "package provenance DSSE envelope has unsupported payloadType '{}'",
            envelope.payload_type
        );
    }
    if trusted_keys.is_empty() {
        bail!("package provenance DSSE verification has no trusted keys");
    }
    let payload = aos_core::encoding::decode_base64_canonical(&envelope.payload)
        .context("decoding package provenance DSSE payload")?;
    let pae = dsse_pae(&envelope.payload_type, &payload);
    let trusted_by_id = trusted_provenance_keys_by_id(trusted_keys)?;
    let mut attempted = HashSet::new();
    for signature in &envelope.signatures {
        if !attempted.insert(signature.key_id.as_str()) {
            continue;
        }
        let Some(trusted) = trusted_by_id.get(signature.key_id.as_str()) else {
            continue;
        };
        let signature_text = decode_dsse_signature(&signature.sig).with_context(|| {
            format!(
                "decoding package provenance signature '{}'",
                signature.key_id
            )
        })?;
        if security::verify_payload_signature(
            &pae,
            &signature_text,
            &trusted.key,
            DSSE_SIGNATURE_NAMESPACE,
        )
        .with_context(|| {
            format!(
                "verifying package provenance DSSE signature '{}'",
                signature.key_id
            )
        })? {
            let statement = serde_json::from_slice(&payload)
                .context("deserializing package provenance DSSE payload")?;
            return Ok((statement, signature.key_id.clone()));
        }
    }
    bail!("package provenance DSSE envelope has no valid signature from a trusted key");
}

/// Verifies a package's registry-hosted DSSE in-toto/SLSA provenance statement.
///
/// # Errors
///
/// Returns an error when the JSONL does not contain exactly one valid DSSE
/// envelope, the envelope is not signed by a trusted key, the statement has
/// the wrong in-toto/SLSA type, the builder identity does not match the
/// signing key, or any subject, dependency, or external parameter fails to
/// match the package metadata.
pub fn verify_package_statement(
    meta: &PackageMeta,
    registry_name: &str,
    jsonl: &str,
    trusted_keys: &[TrustedProvenanceKey],
) -> Result<String> {
    let (statement_value, key_id) = verify_statement_dsse_jsonl(jsonl, trusted_keys)
        .with_context(|| format!("verifying provenance DSSE for package '{}'", meta.name))?;
    let statement: ProvenanceStatement = serde_json::from_value(statement_value)
        .with_context(|| format!("parsing provenance for package '{}'", meta.name))?;

    if statement.statement_type != STATEMENT_TYPE {
        bail!(
            "package '{}' provenance statement has unsupported _type '{}'",
            meta.name,
            statement.statement_type
        );
    }
    if statement.predicate_type != PREDICATE_TYPE {
        bail!(
            "package '{}' provenance statement has unsupported predicateType '{}'",
            meta.name,
            statement.predicate_type
        );
    }
    if statement.predicate.build_definition.build_type != BUILD_TYPE {
        bail!(
            "package '{}' provenance statement has unsupported buildType '{}'",
            meta.name,
            statement.predicate.build_definition.build_type
        );
    }
    let expected_builder_id = builder_id(registry_name, &key_id);
    if statement.predicate.run_details.builder.id != expected_builder_id {
        bail!(
            "package '{}' provenance builder id mismatch: expected '{}', got '{}'",
            meta.name,
            expected_builder_id,
            statement.predicate.run_details.builder.id
        );
    }

    let attestation = &meta.attestation;
    let root_digest = attestation
        .root_digest
        .as_deref()
        .context("package provenance requires root_digest")?;
    let root_hash = attestation.root_hash.as_deref();
    let root_hash_sig = attestation.root_hash_sig.as_deref();
    if root_hash.is_some() != root_hash_sig.is_some() {
        bail!("package provenance root_hash and root_hash_sig must be declared together");
    }
    let provenance = attestation
        .provenance
        .as_deref()
        .context("package does not declare provenance")?;
    let measurement = attestation
        .measurement
        .as_deref()
        .context("package provenance requires measurement")?;

    let params = &statement.predicate.build_definition.external_parameters;
    ensure_eq("package", &params.package, &meta.name)?;
    ensure_eq("version", &params.version, &meta.version)?;
    ensure_eq("platform", &params.platform, &meta.platform)?;
    ensure_eq("store_path", &params.store_path, &meta.store_path)?;
    ensure_eq("root_digest", &params.root_digest, root_digest)?;
    ensure_optional_eq("root_hash", params.root_hash.as_deref(), root_hash)?;
    ensure_optional_eq(
        "root_hash_sig",
        params.root_hash_sig.as_deref(),
        root_hash_sig,
    )?;
    ensure_eq("provenance", &params.provenance, provenance)?;

    let package_subject = subject_named(&statement, &meta.store_path)
        .with_context(|| format!("locating package NAR subject for '{}'", meta.name))?;
    ensure_digest_matches("package NAR", &package_subject.digest, &meta.nar_hash)?;

    let binding_subject_name = format!(
        "aos:package-runtime-binding:{}:{}:{}",
        meta.name, meta.version, meta.platform
    );
    let binding_subject = subject_named(&statement, &binding_subject_name)
        .with_context(|| format!("locating runtime binding subject for '{}'", meta.name))?;
    let binding_digest = sha256_digest_from_map("runtime binding", &binding_subject.digest)?;

    let expected_measurement = aos_registry_format::measurement::package_measurement_digest(
        &meta.name,
        &meta.version,
        root_digest,
        &binding_digest,
    );
    if expected_measurement != measurement {
        bail!(
            "package '{}' provenance runtime binding digest does not match registry measurement",
            meta.name
        );
    }

    let measurement_subject_name = format!(
        "aos:package-measurement:{}:{}:{}",
        meta.name, meta.version, meta.platform
    );
    let measurement_subject = subject_named(&statement, &measurement_subject_name)
        .with_context(|| format!("locating package measurement subject for '{}'", meta.name))?;
    ensure_digest_matches(
        "package measurement",
        &measurement_subject.digest,
        measurement,
    )?;

    if !meta.source_drv.is_empty() {
        if meta.source_nar_hash.is_empty() {
            bail!(
                "package '{}' declares source_drv but no source_nar_hash for provenance",
                meta.name
            );
        }
        let source_uri = format!("nix:{}", meta.source_drv);
        let mut dependencies = statement
            .predicate
            .build_definition
            .resolved_dependencies
            .iter()
            .filter(|dependency| dependency.uri == source_uri);
        let dependency = dependencies.next().with_context(|| {
            format!(
                "package '{}' provenance missing source dependency {}",
                meta.name, source_uri
            )
        })?;
        if dependencies.next().is_some() {
            bail!(
                "package '{}' provenance has duplicate source dependency {}",
                meta.name,
                source_uri
            );
        }
        ensure_digest_matches(
            "source derivation NAR",
            &dependency.digest,
            &meta.source_nar_hash,
        )?;
    }

    Ok(key_id)
}

#[derive(Debug, Deserialize)]
struct ProvenanceStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    #[serde(default)]
    subject: Vec<ProvenanceSubject>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: ProvenancePredicate,
}

#[derive(Debug, Deserialize)]
struct ProvenanceSubject {
    name: String,
    #[serde(default)]
    digest: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ProvenancePredicate {
    #[serde(rename = "buildDefinition")]
    build_definition: ProvenanceBuildDefinition,
    #[serde(rename = "runDetails")]
    run_details: ProvenanceRunDetails,
}

#[derive(Debug, Deserialize)]
struct ProvenanceBuildDefinition {
    #[serde(rename = "buildType")]
    build_type: String,
    #[serde(rename = "externalParameters")]
    external_parameters: ProvenanceExternalParameters,
    #[serde(default, rename = "resolvedDependencies")]
    resolved_dependencies: Vec<ProvenanceDependency>,
}

#[derive(Debug, Deserialize)]
struct ProvenanceExternalParameters {
    package: String,
    version: String,
    platform: String,
    store_path: String,
    root_digest: String,
    #[serde(default)]
    root_hash: Option<String>,
    #[serde(default)]
    root_hash_sig: Option<String>,
    provenance: String,
}

#[derive(Debug, Deserialize)]
struct ProvenanceDependency {
    uri: String,
    #[serde(default)]
    digest: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ProvenanceRunDetails {
    builder: ProvenanceBuilder,
}

#[derive(Debug, Deserialize)]
struct ProvenanceBuilder {
    id: String,
}

fn parse_single_dsse_envelope(jsonl: &str) -> Result<DsseEnvelope> {
    let mut lines = jsonl.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next().context("provenance DSSE JSONL is empty")?;
    if lines.next().is_some() {
        bail!("provenance DSSE JSONL must contain exactly one envelope");
    }
    serde_json::from_str(line).context("deserializing provenance DSSE envelope")
}

fn decode_dsse_signature(encoded: &str) -> Result<String> {
    let bytes = aos_core::encoding::decode_base64_canonical(encoded)
        .context("decoding package provenance DSSE signature")?;
    String::from_utf8(bytes).context("package provenance DSSE signature is not UTF-8")
}

fn subject_named<'a>(
    statement: &'a ProvenanceStatement,
    name: &str,
) -> Result<&'a ProvenanceSubject> {
    let mut matches = statement
        .subject
        .iter()
        .filter(|subject| subject.name == name);
    let subject = matches
        .next()
        .with_context(|| format!("provenance missing subject {name}"))?;
    if matches.next().is_some() {
        bail!("provenance has duplicate subject {name}");
    }
    Ok(subject)
}

pub(super) fn ensure_digest_matches(
    kind: &str,
    digest: &BTreeMap<String, String>,
    expected: &str,
) -> Result<()> {
    if let Some(expected_hex) = sha256_hex_payload(expected) {
        let actual = digest
            .get("sha256")
            .with_context(|| format!("{kind} digest missing sha256 entry"))?;
        if actual.eq_ignore_ascii_case(&expected_hex) {
            return Ok(());
        }
        bail!("{kind} sha256 digest mismatch: expected '{expected_hex}', got '{actual}'");
    }

    let actual = digest
        .get("nix:narHash")
        .with_context(|| format!("{kind} digest missing nix:narHash entry"))?;
    // The statement records the NAR hash in its original spelling (typically
    // the SRI `sha256-<base64>` that `nix path-info` emits), while the loaded
    // registry meta normalizes it to the codebase's canonical `sha256:<nix32>`
    // form. Compare by value so the two encodings of the same digest agree.
    if normalize_sha256_nix32(actual) == normalize_sha256_nix32(expected) {
        return Ok(());
    }
    bail!("{kind} nix:narHash digest mismatch: expected '{expected}', got '{actual}'");
}

fn sha256_digest_from_map(kind: &str, digest: &BTreeMap<String, String>) -> Result<String> {
    let value = digest
        .get("sha256")
        .with_context(|| format!("{kind} digest missing sha256 entry"))?;
    let Some(hex) = sha256_hex_payload(value) else {
        bail!("{kind} digest sha256 entry must be 64 hex characters");
    };
    Ok(format!("sha256:{hex}"))
}
