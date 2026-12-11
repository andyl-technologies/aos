//! Domain TLS probe attestation signing, terminator material resolution, and verification.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use aos_hub_db::db::Database;

/// One canonical DNS answer used as domain-verification evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsProbeRecord {
    /// Canonical owner hostname without a trailing dot.
    pub owner: String,
    /// Closed DNS record type (`A`, `AAAA`, or `CNAME`).
    pub record_type: String,
    /// Canonical IP address or target hostname.
    pub target: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct DnsJsonResponse {
    #[serde(rename = "Status")]
    pub(super) status: i64,
    #[serde(rename = "Answer", default)]
    pub(super) answer: Vec<DnsJsonAnswer>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct DnsJsonAnswer {
    #[serde(rename = "name")]
    pub(super) name: String,
    #[serde(rename = "type")]
    pub(super) record_type: u16,
    pub(super) data: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TlsProbeStatement {
    version: u8,
    issued_at: i64,
    expires_at: i64,
    nonce: String,
    hostname: String,
    pub(super) endpoint_id: String,
    pub(super) endpoint_generation: i64,
    pub(super) responder_key_identity_sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedTlsProbeResponse {
    payload: String,
    signature: String,
}

/// Runtime facts signed by a configured endpoint-generation terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainProbeResponseInput {
    /// Challenge supplied by the controller.
    pub nonce: String,
    /// Canonical request hostname.
    pub hostname: String,
    /// Stable endpoint identity.
    pub endpoint_id: String,
    /// Exact endpoint generation holding the public-key pin.
    pub endpoint_generation: i64,
    /// Response issue time.
    pub issued_at: i64,
}

/// Builds the canonical Ed25519-signed well-known probe response.
///
/// # Errors
///
/// Returns an error for an invalid hostname or generation.
pub fn sign_domain_probe_response(
    signing_key: &ed25519_dalek::SigningKey,
    mut input: DomainProbeResponseInput,
) -> Result<Vec<u8>> {
    input.hostname = aos_hub_db::db::canonical_delivery_hostname(&input.hostname)?;
    anyhow::ensure!(
        input.endpoint_generation > 0,
        "endpoint generation must be positive"
    );
    let statement = TlsProbeStatement {
        version: 2,
        issued_at: input.issued_at,
        expires_at: input.issued_at + TLS_PROOF_MAX_LIFETIME_SECONDS,
        nonce: input.nonce,
        hostname: input.hostname,
        endpoint_id: input.endpoint_id.clone(),
        endpoint_generation: input.endpoint_generation,
        responder_key_identity_sha256: hex::encode(Sha256::digest(
            signing_key.verifying_key().as_bytes(),
        )),
    };
    let payload_bytes = serde_json::to_vec(&statement)?;
    let signature = signing_key.sign(&payload_bytes);
    serde_json::to_vec(&SignedTlsProbeResponse {
        payload: URL_SAFE_NO_PAD.encode(payload_bytes),
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    })
    .map_err(Into::into)
}

/// Private-key material supplied by a terminator.
pub struct DomainProbeTerminatorMaterial {
    /// Per-endpoint-generation signing key resolved from the configured secret reference.
    pub signing_key: ed25519_dalek::SigningKey,
}

/// Resolves private signing material inside the TLS terminator's trust boundary.
pub trait DomainProbeTerminatorProvider: aos_hub_db::backend::BackendBounds {
    /// Resolves one exact provider-owned secret reference.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider cannot prove it installed the exact
    /// endpoint-generation identity.
    fn resolve(
        &self,
        endpoint_id: &str,
        endpoint_generation: i64,
        identity: &aos_hub_db::db::EndpointProbeSigningIdentity,
    ) -> Result<DomainProbeTerminatorMaterial>;
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(clippy::type_complexity)]
struct DomainProbeTerminatorManifestEntry {
    /// Specific endpoint ID, `"*"`, or omitted for a deployment/scope-level fallback.
    #[serde(default)]
    endpoint_id: Option<String>,
    /// Specific endpoint generation, or omitted for a cross-generation fallback.
    #[serde(default)]
    endpoint_generation: Option<i64>,
    /// Optional descriptive deployment or scope tag (for example `"deployment"`).
    #[serde(default)]
    scope: Option<String>,
    /// Exact signer secret reference, or `"*"` for a deployment-level default fallback.
    signer_secret_ref: String,
    signing_seed: String,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum TerminatorLookupKey {
    /// Exact `(endpoint_id, endpoint_generation, signer_secret_ref)` match.
    Exact(String, i64, String),
    /// Endpoint-wide `(endpoint_id, signer_secret_ref)` fallback across generations.
    Endpoint(String, String),
    /// Deployment/scope-level fallback keyed by `signer_secret_ref` (or `"*"` default).
    Deployment(String),
}

enum TerminatorManifestSource {
    Static(std::collections::BTreeMap<TerminatorLookupKey, [u8; 32]>),
    Reloadable {
        #[allow(clippy::type_complexity)]
        loader: Arc<dyn Fn() -> Result<Option<(String, String)>> + Send + Sync>,
        cached: std::sync::Mutex<(
            String,
            std::collections::BTreeMap<TerminatorLookupKey, [u8; 32]>,
        )>,
    },
}

/// In-memory provider loaded from an operator-managed secret manifest.
///
/// Supports exact `(endpointId, endpointGeneration, signerSecretRef)` entries
/// as well as endpoint-level (omitting `endpointGeneration`) and
/// deployment/scope-level fallbacks (omitting both `endpointId` and
/// `endpointGeneration`, or setting `endpointId` to `"*"`). Cryptographic
/// public-key pinning against the endpoint's recorded `public_key` is still
/// enforced on every probe response.
pub struct ManifestDomainProbeTerminatorProvider {
    provider_kind: String,
    source: TerminatorManifestSource,
}

impl ManifestDomainProbeTerminatorProvider {
    fn parse_entries(
        json: &str,
    ) -> Result<std::collections::BTreeMap<TerminatorLookupKey, [u8; 32]>> {
        let entries: Vec<DomainProbeTerminatorManifestEntry> =
            serde_json::from_str(json).context("decoding domain probe terminator manifest")?;
        let mut indexed = std::collections::BTreeMap::new();
        for entry in entries {
            anyhow::ensure!(
                !entry.signer_secret_ref.is_empty(),
                "domain probe signer_secret_ref must not be empty"
            );
            let _ = &entry.scope;
            let seed: [u8; 32] = URL_SAFE_NO_PAD
                .decode(&entry.signing_seed)
                .context("domain probe signing seed is not base64url")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("domain probe signing seed must contain 32 bytes"))?;
            let _ = ed25519_dalek::SigningKey::from_bytes(&seed);

            let normalized_endpoint = entry
                .endpoint_id
                .as_deref()
                .filter(|id| !id.is_empty() && *id != "*")
                .map(str::to_owned);
            let key = match (normalized_endpoint, entry.endpoint_generation) {
                (Some(endpoint_id), Some(endpoint_generation)) => {
                    anyhow::ensure!(endpoint_generation > 0, "invalid endpoint generation");
                    TerminatorLookupKey::Exact(
                        endpoint_id,
                        endpoint_generation,
                        entry.signer_secret_ref,
                    )
                }
                (Some(endpoint_id), None) => {
                    TerminatorLookupKey::Endpoint(endpoint_id, entry.signer_secret_ref)
                }
                (None, None) => TerminatorLookupKey::Deployment(entry.signer_secret_ref),
                (None, Some(_)) => {
                    anyhow::bail!(
                        "domain probe manifest entry with endpointGeneration requires endpointId"
                    );
                }
            };
            anyhow::ensure!(
                indexed.insert(key, seed).is_none(),
                "duplicate terminator identity"
            );
        }
        Ok(indexed)
    }

    /// Loads a secret manifest supplied by a native file or Worker secret.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSON, duplicate identities, or malformed
    /// Ed25519 seed material.
    pub fn from_json(json: &str, provider_kind: &str) -> Result<Self> {
        anyhow::ensure!(
            matches!(provider_kind, "native_file" | "worker_secret"),
            "manifest responder provider must be native_file or worker_secret"
        );
        let indexed = Self::parse_entries(json)?;
        Ok(Self {
            provider_kind: provider_kind.to_string(),
            source: TerminatorManifestSource::Static(indexed),
        })
    }

    /// Loads a dynamically reloadable domain-probe signer manifest.
    ///
    /// `loader` returns `Ok(Some((fingerprint, json)))` when the underlying
    /// file changes. Invalid updates are ignored while retaining the last valid
    /// manifest.
    ///
    /// # Errors
    ///
    /// Returns an error if `provider_kind` is unsupported or the initial
    /// manifest cannot be read or parsed.
    #[allow(clippy::type_complexity)]
    pub fn from_reloadable_loader(
        provider_kind: &str,
        loader: Arc<dyn Fn() -> Result<Option<(String, String)>> + Send + Sync>,
    ) -> Result<Self> {
        anyhow::ensure!(
            matches!(provider_kind, "native_file" | "worker_secret"),
            "manifest responder provider must be native_file or worker_secret"
        );
        let (fingerprint, json) = loader()?.context(
            "reloadable domain-probe signer manifest loader returned empty initial state",
        )?;
        let indexed = Self::parse_entries(&json)?;
        Ok(Self {
            provider_kind: provider_kind.to_string(),
            source: TerminatorManifestSource::Reloadable {
                loader,
                cached: std::sync::Mutex::new((fingerprint, indexed)),
            },
        })
    }

    fn lookup_seed(
        entries: &std::collections::BTreeMap<TerminatorLookupKey, [u8; 32]>,
        endpoint_id: &str,
        endpoint_generation: i64,
        signer_secret_ref: &str,
    ) -> Option<[u8; 32]> {
        entries
            .get(&TerminatorLookupKey::Exact(
                endpoint_id.to_string(),
                endpoint_generation,
                signer_secret_ref.to_string(),
            ))
            .or_else(|| {
                entries.get(&TerminatorLookupKey::Endpoint(
                    endpoint_id.to_string(),
                    signer_secret_ref.to_string(),
                ))
            })
            .or_else(|| {
                entries.get(&TerminatorLookupKey::Deployment(
                    signer_secret_ref.to_string(),
                ))
            })
            .or_else(|| entries.get(&TerminatorLookupKey::Deployment("*".to_string())))
            .copied()
    }
}

impl DomainProbeTerminatorProvider for ManifestDomainProbeTerminatorProvider {
    fn resolve(
        &self,
        endpoint_id: &str,
        endpoint_generation: i64,
        identity: &aos_hub_db::db::EndpointProbeSigningIdentity,
    ) -> Result<DomainProbeTerminatorMaterial> {
        anyhow::ensure!(
            identity.provider == self.provider_kind,
            "endpoint-generation probe provider is not owned by this runtime"
        );
        let seed = match &self.source {
            TerminatorManifestSource::Static(entries) => {
                Self::lookup_seed(entries, endpoint_id, endpoint_generation, &identity.signer_secret_ref)
            }
            TerminatorManifestSource::Reloadable { loader, cached } => {
                let mut guard = cached
                    .lock()
                    .map_err(|_| anyhow::anyhow!("domain probe signer manifest cache poisoned"))?;
                match loader() {
                    Ok(Some((fingerprint, json))) if fingerprint != guard.0 => {
                        match Self::parse_entries(&json) {
                            Ok(fresh) => {
                                tracing::info!(
                                    entries = fresh.len(),
                                    "reloaded domain-probe signer manifest"
                                );
                                *guard = (fingerprint, fresh);
                            }
                            Err(error) => {
                                tracing::warn!(
                                    error = %format!("{error:#}"),
                                    "ignoring invalid updated domain-probe signer manifest; retaining prior verified manifest"
                                );
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "failed reading updated domain-probe signer manifest; retaining prior verified manifest"
                        );
                    }
                }
                Self::lookup_seed(
                    &guard.1,
                    endpoint_id,
                    endpoint_generation,
                    &identity.signer_secret_ref,
                )
            }
        }
        .context("terminator manifest has no matching endpoint or deployment secret reference")?;
        Ok(DomainProbeTerminatorMaterial {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&seed),
        })
    }
}

/// Serves one replay-protected well-known probe response.
///
/// # Errors
///
/// Returns an error for an invalid authority/nonce, absent endpoint-generation
/// pin, provider failure, replay, or database failure.
pub async fn respond_to_domain_probe(
    db: &Database,
    provider: &dyn DomainProbeTerminatorProvider,
    authority: &str,
    nonce: &str,
    now: i64,
) -> Result<Vec<u8>> {
    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(nonce)
        .context("domain probe nonce is not base64url")?;
    anyhow::ensure!(
        nonce_bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&nonce_bytes) == nonce,
        "domain probe nonce is not a canonical 256-bit challenge"
    );
    let authority_url = url::Url::parse(&format!("https://{authority}/"))
        .context("domain probe authority is malformed")?;
    anyhow::ensure!(
        authority_url.port_or_known_default() == Some(443),
        "domain probe responder requires HTTPS port 443"
    );
    let hostname = aos_hub_db::db::canonical_delivery_hostname(
        authority_url
            .host_str()
            .context("domain probe authority has no hostname")?,
    )?;
    let domain = db
        .delivery_domain_by_hostname(&hostname)
        .await?
        .context("domain probe hostname is not configured")?;
    let (endpoint_id, endpoint_generation, identity) =
        db.domain_probe_signing_identity(domain.id).await?;
    let material = provider.resolve(&endpoint_id, endpoint_generation, &identity)?;
    anyhow::ensure!(
        URL_SAFE_NO_PAD.encode(material.signing_key.verifying_key().as_bytes())
            == identity.public_key,
        "terminator private key does not match the endpoint-generation public-key pin"
    );
    let response = sign_domain_probe_response(
        &material.signing_key,
        DomainProbeResponseInput {
            nonce: nonce.to_string(),
            hostname,
            endpoint_id: endpoint_id.clone(),
            endpoint_generation,
            issued_at: now,
        },
    )?;
    anyhow::ensure!(
        db.consume_domain_probe_nonce(nonce, &endpoint_id, endpoint_generation, now)
            .await?,
        "domain probe nonce was already consumed"
    );
    Ok(response)
}

const TLS_PROOF_MAX_LIFETIME_SECONDS: i64 = 30;
const TLS_PROOF_FUTURE_SKEW_SECONDS: i64 = 5;

/// Verifies signed, nonce-bound TLS-terminator identity statements.
#[derive(Clone, Default)]
pub struct DomainTlsProbeVerifier;

impl DomainTlsProbeVerifier {
    /// Creates a verifier for database-issued random challenges.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify(
        &self,
        response: &[u8],
        nonce: &str,
        hostname: &str,
        endpoint_id: &str,
        endpoint_generation: i64,
        identity: &aos_hub_db::db::EndpointProbeSigningIdentity,
        now: i64,
    ) -> Result<TlsProbeStatement> {
        let envelope: SignedTlsProbeResponse = serde_json::from_slice(response)
            .context("decoding signed domain TLS proof envelope")?;
        let payload = aos_core::encoding::decode_base64url_canonical(&envelope.payload)
            .context("domain TLS proof payload is not canonically encoded")?;
        let signature = aos_crypto::ed25519::parse_signature_base64url(&envelope.signature)
            .context("domain TLS proof signature is malformed or non-canonical")?;
        let statement: TlsProbeStatement =
            serde_json::from_slice(&payload).context("decoding signed domain TLS proof")?;
        anyhow::ensure!(
            serde_json::to_vec(&statement)? == payload,
            "domain TLS proof payload is not canonical"
        );
        let verifying_key =
            aos_crypto::ed25519::parse_verifying_key_base64url(&identity.public_key)
                .context("endpoint probe public key is invalid")?;
        aos_crypto::ed25519::verify_strict(&verifying_key, &payload, &signature)
            .map_err(|_| anyhow::anyhow!("domain TLS proof signature is invalid"))?;
        anyhow::ensure!(
            statement.version == 2,
            "unsupported domain TLS proof version"
        );
        anyhow::ensure!(statement.nonce == nonce, "domain TLS proof nonce mismatch");
        anyhow::ensure!(
            statement.responder_key_identity_sha256
                == hex::encode(Sha256::digest(verifying_key.as_bytes())),
            "domain TLS proof signer identity mismatch"
        );
        anyhow::ensure!(
            statement.endpoint_id == endpoint_id
                && statement.endpoint_generation == endpoint_generation,
            "domain TLS proof names another endpoint generation"
        );
        anyhow::ensure!(
            statement.issued_at <= now + TLS_PROOF_FUTURE_SKEW_SECONDS
                && statement.expires_at >= now
                && statement.expires_at >= statement.issued_at
                && statement.expires_at - statement.issued_at <= TLS_PROOF_MAX_LIFETIME_SECONDS,
            "domain TLS proof is outside its freshness window"
        );
        anyhow::ensure!(
            aos_hub_db::db::canonical_delivery_hostname(&statement.hostname)?
                == aos_hub_db::db::canonical_delivery_hostname(hostname)?,
            "domain TLS proof names another hostname"
        );
        Ok(statement)
    }
}
