//! Request authorization and signature dispatch.
//!
//! One request is authorized only when its provider revision, registry,
//! key id, and role all match the configuration and the payload reproduces
//! the request's declared digest. The signature mechanism is then selected
//! from the request algorithm and the configured key material; every other
//! combination is refused.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use aos_oci_types::CONTAINER_DSSE_SIGNATURE_NAMESPACE;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SigningContext, SigningOperation, SigningRequest,
    verify_response_binding,
};
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use ssh_key::{HashAlg, LineEnding};

use crate::config::SignerConfigV1;
use crate::image;
use crate::keys::LoadedKey;
use aos_release_format::signing::exchange::ExchangeRequest;

/// Exact response schema identifier expected by the coordinator.
pub const RESPONSE_SCHEMA_V1: &str = "aos.release.signature-response/v1";

/// SSHSIG namespace for Git commit and tag objects.
const GIT_SSHSIG_NAMESPACE: &str = "git";

/// SSHSIG namespace for registry catalog metadata, separate from bundle TUF.
const CATALOG_TUF_SSHSIG_NAMESPACE: &str = "aos-registry-tuf-v1";

/// SSHSIG namespace for package provenance DSSE envelopes.
///
/// This must equal `aos_package_manager::provenance::DSSE_SIGNATURE_NAMESPACE`; the
/// literal is repeated here so the adapter does not link the package manager.
const PROVENANCE_SSHSIG_NAMESPACE: &str = "aos-package-provenance-dsse-v1";

/// A verified response together with any transformed output bytes.
pub struct SignedExchange {
    /// Response the coordinator verifies against its pinned public material.
    pub response: SignatureResponse,
    /// Signed artifact bytes for transforming operations; empty otherwise.
    pub output: Vec<u8>,
}

/// Authorizes one request against the configuration and produces its signature.
///
/// # Errors
///
/// Returns an error for a noncanonical or invalid request, a payload that does
/// not match the request digest, an unknown provider revision, registry, key,
/// or role, key material that cannot serve the requested algorithm, or a
/// failed external tool.
pub fn sign_exchange(
    config: &SignerConfigV1,
    exchange: &ExchangeRequest,
) -> Result<SignedExchange> {
    let request: SigningRequest = canonical::from_slice(&exchange.request, "signing request")?;
    request.validate()?;
    if canonical::to_vec(&request)? != exchange.request {
        bail!("signing request is not canonical JSON");
    }
    request.verify_payload_bytes(&exchange.payload)?;
    authorize(config, &request)?;
    validate_catalog_metadata(config, &request, &exchange.payload)?;

    let entry = config
        .key(&request.key_id)
        .context("signing request names an unconfigured key")?;
    let key = LoadedKey::load(&entry.material)?;
    let (signature_base64, output) = produce(config, &request, &key, &exchange.payload)?;

    let output_digest = (!output.is_empty()).then(|| Sha256Digest::of_bytes(&output));
    let response = SignatureResponse {
        schema_version: RESPONSE_SCHEMA_V1.to_owned(),
        request_digest: request.digest()?,
        role: request.role,
        key_id: request.key_id.clone(),
        provider_revision: request.provider_revision.clone(),
        algorithm: request.algorithm,
        provider_operation_id: format!("file-signer-{}", request.request_id.replace('/', "-")),
        verification_identity: entry.verification_identity.clone(),
        verification_material_digest: key.verification_material_digest()?,
        output_digest,
        signature_base64,
    };
    // The coordinator applies the same binding check; failing here keeps a
    // malformed response from ever reaching standard output.
    verify_response_binding(&request, &response)?;
    Ok(SignedExchange { response, output })
}

/// Authorizes and signs a batch of detached Ed25519 requests atomically.
///
/// Each referenced key is loaded once for the batch. Every item must authorize
/// against `config`, reproduce its declared payload digest, and select a
/// detached Ed25519 payload-signing algorithm (`ed25519` or `ed25519-payload`).
/// If any item fails, an error is returned before any response is emitted.
///
/// # Errors
///
/// Returns an error for an empty batch, a noncanonical or invalid request, a
/// non-Ed25519 or transforming operation, a payload digest mismatch, an
/// unauthorized registry/role/key, or a key-loading failure.
pub fn sign_ed25519_batch(
    config: &SignerConfigV1,
    exchanges: &[ExchangeRequest],
) -> Result<Vec<SignatureResponse>> {
    if exchanges.is_empty() {
        bail!("batch signing request is empty");
    }

    let mut loaded_keys: BTreeMap<String, (&crate::config::KeyEntry, LoadedKey)> = BTreeMap::new();
    let mut responses = Vec::with_capacity(exchanges.len());

    for (index, exchange) in exchanges.iter().enumerate() {
        let request: SigningRequest =
            canonical::from_slice(&exchange.request, "signing request")
                .with_context(|| format!("decoding batch signing request {index}"))?;
        request
            .validate()
            .with_context(|| format!("validating batch signing request {index}"))?;
        if canonical::to_vec(&request)? != exchange.request {
            bail!("batch signing request {index} is not canonical JSON");
        }
        request
            .verify_payload_bytes(&exchange.payload)
            .with_context(|| format!("verifying batch signing payload {index}"))?;
        authorize(config, &request)
            .with_context(|| format!("authorizing batch signing request {index}"))?;

        if request.operation != SigningOperation::SignPayload
            || !matches!(
                request.algorithm,
                SignatureAlgorithm::Ed25519 | SignatureAlgorithm::Ed25519Payload
            )
        {
            bail!(
                "batch signing request {index} must use detached Ed25519 payload signing, got {:?}/{:?}",
                request.operation,
                request.algorithm
            );
        }

        if !loaded_keys.contains_key(&request.key_id) {
            let entry = config
                .key(&request.key_id)
                .context("signing request names an unconfigured key")?;
            let key = LoadedKey::load(&entry.material)?;
            loaded_keys.insert(request.key_id.clone(), (entry, key));
        }
        let (entry, key) = loaded_keys
            .get(&request.key_id)
            .context("loaded signing key disappeared from batch cache")?;

        let (signature_base64, output) = produce(config, &request, key, &exchange.payload)?;
        if !output.is_empty() {
            bail!("detached batch signing request {index} produced transformed output");
        }

        let response = SignatureResponse {
            schema_version: RESPONSE_SCHEMA_V1.to_owned(),
            request_digest: request.digest()?,
            role: request.role,
            key_id: request.key_id.clone(),
            provider_revision: request.provider_revision.clone(),
            algorithm: request.algorithm,
            provider_operation_id: format!("file-signer-{}", request.request_id.replace('/', "-")),
            verification_identity: entry.verification_identity.clone(),
            verification_material_digest: key.verification_material_digest()?,
            output_digest: None,
            signature_base64,
        };
        verify_response_binding(&request, &response)?;
        responses.push(response);
    }

    Ok(responses)
}

/// Rejects requests outside the configured provider, registry, and role policy.
fn authorize(config: &SignerConfigV1, request: &SigningRequest) -> Result<()> {
    if request.provider_revision != config.provider_revision {
        bail!(
            "signing request names provider revision {} but this adapter is {}",
            request.provider_revision,
            config.provider_revision
        );
    }
    if !config.registries.contains(&request.registry) {
        bail!(
            "this adapter does not sign for registry {}",
            request.registry
        );
    }
    let entry = config
        .key(&request.key_id)
        .with_context(|| format!("key {} is not configured", request.key_id))?;
    if !entry.roles.contains(&request.role) {
        bail!(
            "key {} is not authorized for role {:?}",
            request.key_id,
            request.role
        );
    }
    Ok(())
}

fn validate_catalog_metadata(
    config: &SignerConfigV1,
    request: &SigningRequest,
    payload: &[u8],
) -> Result<()> {
    let SigningContext::CatalogTuf {
        catalog_registry,
        metadata_role,
        metadata_version,
    } = &request.context
    else {
        return Ok(());
    };
    let entry = config
        .key(&request.key_id)
        .context("catalog authority is not configured")?;
    let crate::config::KeyMaterial::OpensshEd25519 { trust_line, .. } = &entry.material else {
        bail!("catalog metadata requires an OpenSSH registry roster identity");
    };
    let alias = trust_line
        .split(':')
        .next()
        .context("registry trust line has no alias")?;
    if alias != catalog_registry {
        bail!("catalog alias does not match the authorized registry roster key");
    }
    let metadata: serde_json::Value = canonical::from_slice(payload, "registry catalog metadata")?;
    let expected_schema = format!("https://andyl.com/aos/registry/tuf/{metadata_role}/v1");
    if metadata.get("schema").and_then(serde_json::Value::as_str) != Some(expected_schema.as_str())
        || metadata
            .get("spec_version")
            .and_then(serde_json::Value::as_str)
            != Some("aos-tuf-1")
        || metadata.get("registry").and_then(serde_json::Value::as_str)
            != Some(catalog_registry.as_str())
        || metadata.get("version").and_then(serde_json::Value::as_u64) != Some(*metadata_version)
    {
        bail!("catalog metadata headers differ from the authorized signing context");
    }
    Ok(())
}

/// Produces the detached signature or transformed output for one request.
fn produce(
    config: &SignerConfigV1,
    request: &SigningRequest,
    key: &LoadedKey,
    payload: &[u8],
) -> Result<(String, Vec<u8>)> {
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let detached = |signature: String| Ok((signature, Vec::new()));
    let transformed = |output: Vec<u8>| Ok((String::new(), output));

    match (request.algorithm, request.operation, key) {
        (SignatureAlgorithm::Ed25519, SigningOperation::SignPayload, LoadedKey::Ed25519(key)) => {
            let digest = request.digest()?;
            detached(encode(&key.sign(digest.as_bytes()).to_bytes()))
        }
        (
            SignatureAlgorithm::Ed25519Payload,
            SigningOperation::SignPayload,
            LoadedKey::Ed25519(key),
        ) => detached(encode(&key.sign(payload).to_bytes())),
        (SignatureAlgorithm::SshsigEd25519, _, LoadedKey::Openssh { key, .. }) => {
            let namespace = sshsig_namespace(request)?;
            let signature = key
                .sign(namespace, HashAlg::Sha512, payload)
                .context("creating SSHSIG signature")?;
            let armored = signature
                .to_pem(LineEnding::LF)
                .context("encoding SSHSIG signature")?;
            detached(encode(armored.as_bytes()))
        }
        (
            SignatureAlgorithm::PublicKeySha256,
            SigningOperation::SignPayload,
            LoadedKey::Rsa {
                private_key_path, ..
            },
        ) => detached(encode(&image::rsa_sha256_sign(
            config.tool("openssl")?,
            private_key_path,
            payload,
        )?)),
        (
            SignatureAlgorithm::Authenticode,
            SigningOperation::SignPe,
            LoadedKey::Rsa {
                private_key_path,
                public_path,
                certificate: true,
                ..
            },
        ) => transformed(image::sign_pe(
            config.tool("sbsign")?,
            private_key_path,
            public_path,
            payload,
        )?),
        (
            SignatureAlgorithm::KernelModule,
            SigningOperation::SignKernelModule,
            LoadedKey::Rsa {
                private_key_path,
                public_path,
                certificate: true,
                ..
            },
        ) => transformed(image::sign_kernel_module(
            config.tool("openssl")?,
            private_key_path,
            public_path,
            payload,
        )?),
        (
            SignatureAlgorithm::PcrPolicy,
            SigningOperation::SignPcrPolicy,
            LoadedKey::Rsa {
                private_key_path, ..
            },
        ) => transformed(image::sign_pcr_policy(
            config.tool("openssl")?,
            private_key_path,
            payload,
        )?),
        _ => bail!(
            "key {} cannot perform {:?} with {:?}",
            request.key_id,
            request.operation,
            request.algorithm
        ),
    }
}

/// Selects the SSHSIG namespace the coordinator verifies for this context.
fn sshsig_namespace(request: &SigningRequest) -> Result<&'static str> {
    match (&request.context, request.operation) {
        (SigningContext::Git { .. }, SigningOperation::SignGitObject) => Ok(GIT_SSHSIG_NAMESPACE),
        (SigningContext::CatalogTuf { .. }, SigningOperation::SignPayload) => {
            Ok(CATALOG_TUF_SSHSIG_NAMESPACE)
        }
        (SigningContext::Payload { artifact_kind }, SigningOperation::SignPayload)
            if artifact_kind == "package-provenance-dsse" =>
        {
            Ok(PROVENANCE_SSHSIG_NAMESPACE)
        }
        (SigningContext::Payload { artifact_kind }, SigningOperation::SignPayload)
            if artifact_kind == "container-provenance-dsse" =>
        {
            Ok(CONTAINER_DSSE_SIGNATURE_NAMESPACE)
        }
        (SigningContext::Payload { artifact_kind }, SigningOperation::SignPayload)
            if artifact_kind == "release-catalog" =>
        {
            Ok(aos_release_format::catalog::RELEASE_CATALOG_SIGNATURE_NAMESPACE)
        }
        (SigningContext::Container { .. }, SigningOperation::SignPayload) => {
            Ok(CONTAINER_DSSE_SIGNATURE_NAMESPACE)
        }
        _ => bail!(
            "SSHSIG signing requires Git, registry catalog metadata, release catalog, container DSSE, or provenance DSSE context"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use aos_release_format::signing::{
        SIGNING_REQUEST_DOMAIN, SignerRole, TrustedEd25519Key, verify_ed25519_response,
    };
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::config::{CONFIG_SCHEMA_V1, KeyEntry, KeyMaterial, ToolPaths};
    use crate::keys::tests::{write_ed25519_pem, write_openssh_key};

    const SEED: [u8; 32] = [11_u8; 32];

    fn request(role: SignerRole, key_id: &str, payload: &[u8]) -> SigningRequest {
        SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.into(),
            request_id: "test/request-1".into(),
            nonce: "ab".repeat(32),
            registry: "andyl/experimental".into(),
            release_id: "release-1".into(),
            plan_digest: Sha256Digest::of_bytes("plan"),
            manifest_digest: None,
            role,
            key_id: key_id.into(),
            provider_revision: "test-provider-v1".into(),
            algorithm: SignatureAlgorithm::Ed25519,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Payload {
                artifact_kind: "evidence".into(),
            },
            payload_digest: Sha256Digest::of_bytes(payload),
            approval_policy_digest: Sha256Digest::of_bytes("approval"),
        }
    }

    fn config(dir: &Path) -> SignerConfigV1 {
        let ed25519 = write_ed25519_pem(dir, SEED);
        let (openssh, blob) = write_openssh_key(dir, [12_u8; 32]);
        for path in [&ed25519, &openssh] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        SignerConfigV1 {
            schema_version: CONFIG_SCHEMA_V1.into(),
            provider_revision: "test-provider-v1".into(),
            registries: vec!["andyl/experimental".into()],
            tools: ToolPaths::default(),
            keys: vec![
                KeyEntry {
                    key_id: "evidence-v1".into(),
                    roles: vec![SignerRole::ReleaseEvidence, SignerRole::Qualification],
                    verification_identity: "evidence-authority".into(),
                    material: KeyMaterial::Ed25519Pkcs8Pem {
                        private_key: ed25519,
                    },
                },
                KeyEntry {
                    key_id: "registry-v1".into(),
                    roles: vec![SignerRole::Registry],
                    verification_identity: "registry-authority".into(),
                    material: KeyMaterial::OpensshEd25519 {
                        private_key: openssh,
                        trust_line: format!("test:Ed25519:{blob}"),
                    },
                },
            ],
        }
    }

    fn exchange(request: &SigningRequest, payload: &[u8]) -> ExchangeRequest {
        ExchangeRequest {
            request: canonical::to_vec(request).unwrap(),
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn detached_ed25519_responses_verify_against_the_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let payload = b"canonical evidence";
        let request = request(SignerRole::ReleaseEvidence, "evidence-v1", payload);

        let signed = sign_exchange(&config, &exchange(&request, payload)).unwrap();

        assert!(signed.output.is_empty());
        assert_eq!(signed.response.verification_identity, "evidence-authority");
        let trusted = TrustedEd25519Key {
            key_id: "evidence-v1".into(),
            public_key: SigningKey::from_bytes(&SEED).verifying_key().to_bytes(),
        };
        verify_ed25519_response(&request, &signed.response, &trusted).unwrap();
    }

    #[test]
    fn raw_payload_mode_signs_exact_payload_bytes() {
        use ed25519_dalek::Verifier as _;

        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let payload = b"sha256:0000";
        let mut request = request(SignerRole::Qualification, "evidence-v1", payload);
        request.algorithm = SignatureAlgorithm::Ed25519Payload;
        request.context = SigningContext::Payload {
            artifact_kind: "qualification-receipt-digest".into(),
        };

        let signed = sign_exchange(&config, &exchange(&request, payload)).unwrap();

        let signature = base64::engine::general_purpose::STANDARD
            .decode(&signed.response.signature_base64)
            .unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        SigningKey::from_bytes(&SEED)
            .verifying_key()
            .verify(payload, &signature)
            .unwrap();
    }

    #[test]
    fn rsa_payload_signing_requires_the_configured_openssl_tool() {
        let dir = tempfile::tempdir().unwrap();
        let private_key = dir.path().join("private.pem");
        let public_key = dir.path().join("public.pem");
        std::fs::write(&private_key, "nonempty private key fixture").unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&private_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&public_key, "public key fixture").unwrap();

        let mut config = config(dir.path());
        config.keys.push(KeyEntry {
            key_id: "rsa-v1".into(),
            roles: vec![SignerRole::ReleaseEvidence],
            verification_identity: "rsa-authority".into(),
            material: KeyMaterial::RsaPublicPem {
                private_key,
                public_key,
            },
        });
        let payload = b"signed payload";
        let mut request = request(SignerRole::ReleaseEvidence, "rsa-v1", payload);
        request.algorithm = SignatureAlgorithm::PublicKeySha256;

        let error = match sign_exchange(&config, &exchange(&request, payload)) {
            Ok(_) => panic!("RSA signing unexpectedly succeeded without OpenSSL"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("signer configuration does not name the openssl tool")
        );
    }

    #[test]
    fn sshsig_git_signatures_verify_in_the_git_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let payload = b"tree 0000\nauthor a\n";
        let mut request = request(SignerRole::Registry, "registry-v1", payload);
        request.algorithm = SignatureAlgorithm::SshsigEd25519;
        request.operation = SigningOperation::SignGitObject;
        request.context = SigningContext::Git {
            object_kind: "commit".into(),
        };

        let signed = sign_exchange(&config, &exchange(&request, payload)).unwrap();

        let armored = base64::engine::general_purpose::STANDARD
            .decode(&signed.response.signature_base64)
            .unwrap();
        let signature = ssh_key::SshSig::from_pem(&armored).unwrap();
        let KeyMaterial::OpensshEd25519 { trust_line, .. } = &config.keys[1].material else {
            panic!("expected OpenSSH material");
        };
        let blob = trust_line.rsplit(':').next().unwrap();
        let public = ssh_key::PublicKey::from_openssh(&format!("ssh-ed25519 {blob}")).unwrap();
        public.verify("git", payload, &signature).unwrap();
        assert_eq!(
            signed.response.verification_material_digest,
            Sha256Digest::of_bytes(trust_line.as_bytes())
        );
    }

    #[test]
    fn provenance_signatures_are_bound_to_their_artifact_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.keys[1].roles = vec![SignerRole::Provenance];
        let payload = b"DSSEv1 public payload";
        let KeyMaterial::OpensshEd25519 { trust_line, .. } = &config.keys[1].material else {
            panic!("expected OpenSSH material");
        };
        let blob = trust_line.rsplit(':').next().unwrap();
        let public = ssh_key::PublicKey::from_openssh(&format!("ssh-ed25519 {blob}")).unwrap();

        for (kind, namespace, other_namespace) in [
            (
                "package-provenance-dsse",
                PROVENANCE_SSHSIG_NAMESPACE,
                CONTAINER_DSSE_SIGNATURE_NAMESPACE,
            ),
            (
                "container-provenance-dsse",
                CONTAINER_DSSE_SIGNATURE_NAMESPACE,
                PROVENANCE_SSHSIG_NAMESPACE,
            ),
        ] {
            let mut request = request(SignerRole::Provenance, "registry-v1", payload);
            request.algorithm = SignatureAlgorithm::SshsigEd25519;
            request.context = SigningContext::Payload {
                artifact_kind: kind.into(),
            };

            let signed = sign_exchange(&config, &exchange(&request, payload)).unwrap();
            let armored = base64::engine::general_purpose::STANDARD
                .decode(&signed.response.signature_base64)
                .unwrap();
            let signature = ssh_key::SshSig::from_pem(&armored).unwrap();

            public.verify(namespace, payload, &signature).unwrap();
            assert!(public.verify(other_namespace, payload, &signature).is_err());
            assert!(public.verify("git", payload, &signature).is_err());
        }
    }

    #[test]
    fn container_role_signs_dsse_pae_in_container_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.keys[1].roles = vec![SignerRole::Container];
        let payload = b"DSSEv1 container signature input payload";
        let KeyMaterial::OpensshEd25519 { trust_line, .. } = &config.keys[1].material else {
            panic!("expected OpenSSH material");
        };
        let blob = trust_line.rsplit(':').next().unwrap();
        let public = ssh_key::PublicKey::from_openssh(&format!("ssh-ed25519 {blob}")).unwrap();

        let mut req = request(SignerRole::Container, "registry-v1", payload);
        req.algorithm = SignatureAlgorithm::SshsigEd25519;
        req.context = SigningContext::Container {
            repository: "aos".into(),
            image: "aos".into(),
            release_tag: "2026.12.0".into(),
        };

        let signed = sign_exchange(&config, &exchange(&req, payload)).unwrap();
        let armored = base64::engine::general_purpose::STANDARD
            .decode(&signed.response.signature_base64)
            .unwrap();
        let signature = ssh_key::SshSig::from_pem(&armored).unwrap();

        public
            .verify(CONTAINER_DSSE_SIGNATURE_NAMESPACE, payload, &signature)
            .unwrap();
        assert!(
            public
                .verify(PROVENANCE_SSHSIG_NAMESPACE, payload, &signature)
                .is_err()
        );
        assert!(public.verify("git", payload, &signature).is_err());

        // Wrong role with SigningContext::Container must be rejected.
        req.role = SignerRole::Provenance;
        assert!(sign_exchange(&config, &exchange(&req, payload)).is_err());
    }

    #[test]
    fn catalog_metadata_provider_binds_role_version_and_separate_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let payload = br#"{"schema":"https://andyl.com/aos/registry/tuf/targets/v1","spec_version":"aos-tuf-1","registry":"test","version":2}"#;
        let mut request = request(SignerRole::Registry, "registry-v1", payload);
        request.algorithm = SignatureAlgorithm::SshsigEd25519;
        request.context = SigningContext::CatalogTuf {
            catalog_registry: "test".into(),
            metadata_role: "targets".into(),
            metadata_version: 2,
        };

        let signed = sign_exchange(&config, &exchange(&request, payload)).unwrap();
        let armored = base64::engine::general_purpose::STANDARD
            .decode(&signed.response.signature_base64)
            .unwrap();
        let signature = ssh_key::SshSig::from_pem(&armored).unwrap();
        let KeyMaterial::OpensshEd25519 { trust_line, .. } = &config.keys[1].material else {
            panic!("expected registry OpenSSH authority");
        };
        let blob = trust_line.rsplit(':').next().unwrap();
        let public = ssh_key::PublicKey::from_openssh(&format!("ssh-ed25519 {blob}")).unwrap();

        public
            .verify(CATALOG_TUF_SSHSIG_NAMESPACE, payload, &signature)
            .unwrap();
        assert!(public.verify("git", payload, &signature).is_err());
        assert!(
            public
                .verify(PROVENANCE_SSHSIG_NAMESPACE, payload, &signature)
                .is_err()
        );
        request.context = SigningContext::CatalogTuf {
            catalog_registry: "test".into(),
            metadata_role: "root".into(),
            metadata_version: 2,
        };
        assert!(sign_exchange(&config, &exchange(&request, payload)).is_err());
        request.context = SigningContext::CatalogTuf {
            catalog_registry: "test".into(),
            metadata_role: "targets".into(),
            metadata_version: 3,
        };
        assert!(sign_exchange(&config, &exchange(&request, payload)).is_err());
        request.role = SignerRole::TufTargets;
        assert!(sign_exchange(&config, &exchange(&request, payload)).is_err());
        request.role = SignerRole::Registry;
        request.context = SigningContext::CatalogTuf {
            catalog_registry: "another-alias".into(),
            metadata_role: "targets".into(),
            metadata_version: 2,
        };
        assert!(sign_exchange(&config, &exchange(&request, payload)).is_err());
    }

    #[test]
    fn refuses_foreign_registries_roles_and_changed_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let payload = b"payload";

        let mut foreign = request(SignerRole::ReleaseEvidence, "evidence-v1", payload);
        foreign.registry = "andyl/main".into();
        assert!(sign_exchange(&config, &exchange(&foreign, payload)).is_err());

        let wrong_role = request(SignerRole::TufRoot, "evidence-v1", payload);
        assert!(sign_exchange(&config, &exchange(&wrong_role, payload)).is_err());

        let mut revision = request(SignerRole::ReleaseEvidence, "evidence-v1", payload);
        revision.provider_revision = "other-provider".into();
        assert!(sign_exchange(&config, &exchange(&revision, payload)).is_err());

        let request = request(SignerRole::ReleaseEvidence, "evidence-v1", payload);
        assert!(sign_exchange(&config, &exchange(&request, b"changed")).is_err());
    }

    #[test]
    fn batch_signing_signs_multiple_ed25519_payloads_and_rejects_bad_items() {
        use ed25519_dalek::Verifier as _;

        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.keys[0].roles.push(SignerRole::Cache);
        let p1 = b"1;/nix/store/aaa-one;sha256:111;10;";
        let p2 = b"1;/nix/store/bbb-two;sha256:222;20;";

        let mut r1 = request(SignerRole::Cache, "evidence-v1", p1);
        r1.request_id = "narinfo-1".into();
        r1.algorithm = SignatureAlgorithm::Ed25519Payload;
        r1.context = SigningContext::Payload {
            artifact_kind: "narinfo-fingerprint".into(),
        };

        let mut r2 = request(SignerRole::Cache, "evidence-v1", p2);
        r2.request_id = "narinfo-2".into();
        r2.nonce = "cd".repeat(32);
        r2.algorithm = SignatureAlgorithm::Ed25519Payload;
        r2.context = SigningContext::Payload {
            artifact_kind: "narinfo-fingerprint".into(),
        };

        let responses =
            sign_ed25519_batch(&config, &[exchange(&r1, p1), exchange(&r2, p2)]).unwrap();
        assert_eq!(responses.len(), 2);

        let verifying_key = SigningKey::from_bytes(&SEED).verifying_key();
        for ((req, payload), resp) in [(&r1, p1.as_slice()), (&r2, p2.as_slice())]
            .into_iter()
            .zip(&responses)
        {
            verify_response_binding(req, resp).unwrap();
            let raw = base64::engine::general_purpose::STANDARD
                .decode(&resp.signature_base64)
                .unwrap();
            let sig = ed25519_dalek::Signature::from_slice(&raw).unwrap();
            verifying_key.verify(payload, &sig).unwrap();
        }

        // Empty batch fails closed.
        assert!(sign_ed25519_batch(&config, &[]).is_err());

        // One tampered payload fails the entire batch atomically.
        assert!(
            sign_ed25519_batch(&config, &[exchange(&r1, p1), exchange(&r2, b"wrong")]).is_err()
        );

        // Non-Ed25519 algorithm is rejected in batch mode.
        let mut ssh_req = request(SignerRole::Registry, "registry-v1", p1);
        ssh_req.algorithm = SignatureAlgorithm::SshsigEd25519;
        ssh_req.operation = SigningOperation::SignGitObject;
        ssh_req.context = SigningContext::Git {
            object_kind: "commit".into(),
        };
        assert!(sign_ed25519_batch(&config, &[exchange(&ssh_req, p1)]).is_err());
    }

    #[test]
    fn release_catalog_sshsig_signs_under_dedicated_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let payload = br#"{"schema_version":"aos.release.catalog/v1"}"#;
        let mut req = request(SignerRole::Registry, "registry-v1", payload);
        req.algorithm = SignatureAlgorithm::SshsigEd25519;
        req.operation = SigningOperation::SignPayload;
        req.context = SigningContext::Payload {
            artifact_kind: "release-catalog".into(),
        };

        let signed = sign_exchange(&config, &exchange(&req, payload)).unwrap();
        let armored = base64::engine::general_purpose::STANDARD
            .decode(&signed.response.signature_base64)
            .unwrap();
        let signature = ssh_key::SshSig::from_pem(&armored).unwrap();
        let KeyMaterial::OpensshEd25519 { trust_line, .. } = &config.keys[1].material else {
            panic!("expected registry OpenSSH key");
        };
        let blob = trust_line.rsplit(':').next().unwrap();
        let public = ssh_key::PublicKey::from_openssh(&format!("ssh-ed25519 {blob}")).unwrap();
        public
            .verify(
                aos_release_format::catalog::RELEASE_CATALOG_SIGNATURE_NAMESPACE,
                payload,
                &signature,
            )
            .unwrap();
        assert!(public.verify("git", payload, &signature).is_err());
    }
}
