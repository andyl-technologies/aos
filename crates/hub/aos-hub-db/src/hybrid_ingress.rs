//! Signed request context for the hybrid Worker's Native origin.
//!
//! The public Worker is the only caller allowed onto the hybrid origin. Its
//! assertion binds the public authority and transport facts to the exact
//! method, path, and body forwarded to Native. The origin verifies it before
//! any route, authentication, or rate-limit middleware can use those facts.

pub mod live;
mod oci_manifest;
pub mod projection;

pub use projection::{HybridNarinfoProjection, HybridNarinfoSignature, HybridObjectProjection};

pub use oci_manifest::{
    HYBRID_OCI_MANIFEST_UPLOAD_QUERY, HybridOciManifestAdmission, HybridOciManifestCompletion,
    HybridOciManifestPreflight, MAX_HYBRID_OCI_MANIFEST_BYTES, OciDocumentEffect,
};

use std::collections::BTreeMap;
use std::net::IpAddr;

#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Header carrying the compact signed Worker ingress assertion.
pub const HYBRID_INGRESS_HEADER: &str = "x-aos-hybrid-ingress";
/// Internal response header carrying an exact Worker-side R2 delivery grant.
pub const HYBRID_DELIVERY_HEADER: &str = "x-aos-hybrid-delivery";
/// Internal response header carrying Native request processing time in milliseconds.
pub const HYBRID_NATIVE_DURATION_HEADER: &str = "x-aos-hybrid-native-ms";
/// Private request header selecting one Worker-owned upload phase.
pub const HYBRID_UPLOAD_PHASE_HEADER: &str = "x-aos-hybrid-upload-phase";
/// Maximum required R2 placements in one bounded publication admission.
pub const MAX_HYBRID_PUBLICATION_PLACEMENTS: usize = 32;
/// Selects the final-body adapter after bodyless current OCI authorization.
///
/// This response grants no provider effect. A nonempty body requires its own
/// exact chunk admission, and final publication retains its existing claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridOciFinalAdmission {
    /// Uses the bounded External stream adapter instead of managed staging.
    pub external: bool,
    /// Allows only an empty completion replay of the exact frozen digest.
    ///
    /// This routing hint grants no new chunk admission or provider effect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub completion_only: bool,
}

/// Signed bodyless authorization phase for an OCI final upload request.
pub const HYBRID_OCI_FINAL_AUTHORIZATION_PHASE: &str = "authorize-final";

/// Maximum accepted body for one OCI resumable upload chunk.
pub const MAX_HYBRID_OCI_CHUNK_BYTES: usize = 20 * 1024 * 1024;

/// Identifies caller headers that cannot supply hybrid transport evidence.
///
/// Both the Worker and Native origin remove these headers before reconstructing
/// transport context from the signed ingress assertion. Application inputs such
/// as `x-aos-console-route` and `x-aos-csrf` remain subject to the shared router's
/// session, CSRF, closed route, and live permission checks.
#[must_use]
pub fn is_hybrid_transport_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "forwarded"
        || name.starts_with("x-forwarded-")
        || matches!(
            name.as_str(),
            "x-aos-hybrid-ingress"
                | "x-aos-hybrid-delivery"
                | "x-aos-hybrid-live-delivery"
                | "x-aos-hybrid-native-ms"
                | "x-aos-delivery-attestation"
                | "x-aos-client-ip"
        )
}

/// Checks the optional Distribution upload range against one contiguous chunk.
#[must_use]
pub fn oci_chunk_range_matches(value: Option<&str>, offset: u64, length: usize) -> bool {
    let Some(value) = value else {
        return true;
    };
    let value = value.strip_prefix("bytes ").unwrap_or(value);
    let Some((start, end)) = value.split_once('-') else {
        return false;
    };
    let Ok(start) = start.parse::<u64>() else {
        return false;
    };
    let Ok(end) = end.parse::<u64>() else {
        return false;
    };
    start == offset
        && u64::try_from(length)
            .ok()
            .and_then(|length| offset.checked_add(length.saturating_sub(1)))
            == Some(end)
}

/// Returns whether an HTTP method is mutating for hybrid ingress replay
/// admission. Safe read-only methods (`GET`, `HEAD`, `OPTIONS`) return `false`;
/// every other method requires durable single-use nonce admission.
#[must_use]
pub fn is_mutating_method(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// Returns the lowercase SHA-256 commitment used by ingress assertions.
#[must_use]
pub fn body_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Marks a verified Worker-to-Native request for data-plane route fencing.
#[derive(Clone, Copy, Debug)]
pub struct HybridOriginRequest;

const MAX_LIFETIME_SECONDS: i64 = 30;
/// Extended ingress assertion lifetime (in seconds) for heavy publication
/// control RPCs that legitimately run multi-second database transactions.
pub const LONG_RPC_LIFETIME_SECONDS: i64 = 120;
const FUTURE_SKEW_SECONDS: i64 = 5;

/// Returns whether `path_and_query` identifies a heavy publication control RPC
/// permitted to use the extended [`LONG_RPC_LIFETIME_SECONDS`] origin fetch
/// timeout and ingress assertion window.
#[must_use]
pub fn is_long_publication_control_rpc(path_and_query: &str) -> bool {
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    matches!(
        path,
        "/aos.hub.v1.PublishService/CommitRegistryPublication"
            | "/aos.hub.v1.PublishService/SealRegistryPublicationManifest"
            | "/aos.hub.v1.PublishService/BeginRegistryPublicationManifest"
            | "/aos.hub.v1.PublishService/PublishReleaseTimestamp"
            | "/aos.hub.v1.PublishService/FinalizeStagedRelease"
            | "/aos.hub.v1.DirectUploadService/CompleteBatch"
    )
}

/// Returns the maximum allowed ingress assertion lifetime (in seconds) for
/// `(method, path_and_query)`.
#[must_use]
pub fn max_assertion_lifetime_secs(method: &str, path_and_query: &str) -> i64 {
    if method == "POST" && is_long_publication_control_rpc(path_and_query) {
        LONG_RPC_LIFETIME_SECONDS
    } else {
        MAX_LIFETIME_SECONDS
    }
}

fn map_envelope_error(err: aos_crypto::EnvelopeError) -> HybridIngressError {
    match err {
        aos_crypto::EnvelopeError::InvalidKey => HybridIngressError::WeakKey,
        aos_crypto::EnvelopeError::InvalidSignature => HybridIngressError::InvalidSignature,
        aos_crypto::EnvelopeError::InvalidFormat
        | aos_crypto::EnvelopeError::InvalidEncoding
        | aos_crypto::EnvelopeError::InvalidMacLength { .. }
        | aos_crypto::EnvelopeError::PayloadTooLarge { .. } => HybridIngressError::Malformed,
    }
}

/// The public request facts attested by the Worker ingress.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridIngressAssertion {
    /// The wire format version. Only version 1 is accepted.
    pub version: u8,
    /// Deployment identity shared by the Worker and Native Hub.
    pub deployment_id: String,
    /// Monotonic deployment incarnation minted on snapshot restore (`RUN-14`).
    ///
    /// Omitted (`None`) represents incarnation `0` for backward compatibility
    /// before any restore; after a restore bumps `deployment_incarnation` above
    /// `0`, envelopes lacking the matching incarnation are refused fail-closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_incarnation: Option<u64>,
    /// Unix time when the Worker signed the request.
    pub issued_at: i64,
    /// Unix time after which the origin rejects the request.
    pub expires_at: i64,
    /// Unique request identifier for tracing and replay investigation.
    pub request_id: String,
    /// Public client-facing scheme, always HTTPS in hybrid mode.
    pub scheme: String,
    /// Public authority, including a non-default port.
    pub authority: String,
    /// Uppercase HTTP method.
    pub method: String,
    /// Exact path and query supplied by the public client.
    pub path_and_query: String,
    /// SHA-256 of the request body sent to the origin.
    pub body_sha256: String,
    /// Exact private upload phase authenticated by the Worker, absent for ordinary requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_phase: Option<String>,
    /// Client IP verified by the Cloudflare ingress.
    pub client_ip: String,
}

impl HybridIngressAssertion {
    /// Returns the effective deployment incarnation attested by this envelope
    /// (`0` when omitted for pre-restore backward compatibility).
    #[must_use]
    pub const fn effective_incarnation(&self) -> u64 {
        match self.deployment_incarnation {
            Some(incarnation) => incarnation,
            None => 0,
        }
    }
}

/// Exact object snapshot that Native authorizes the Worker to deliver.
///
/// Native emits this only after the shared delivery route and surface read
/// authorization succeed. The origin middleware binds it to the signed
/// request before the Worker opens the selected object store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridDeliveryTarget {
    /// Full key within the selected binding, excluding its binding-owned prefix.
    pub object_key: String,
    /// External binding selected by Native, or `None` for deployment R2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_binding: Option<HybridDeliveryBinding>,
    /// Size observed from the selected placement.
    pub object_size: u64,
    /// Strong provider version observed with the size.
    pub object_etag: String,
    /// Shared surface MIME classification.
    pub content_type: String,
    /// Shared surface cache policy.
    pub cache_control: String,
    /// Whether delivery must sandbox and download the producer document.
    pub producer_document: bool,
    /// Exact HTTP plan for an immutable object, including its selected range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_response: Option<HybridPlannedDelivery>,
}

/// SQL identity and version of an external binding selected for byte delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridDeliveryBinding {
    /// Binding whose currently published snapshot the Worker must resolve.
    pub binding_id: i64,
    /// Binding version observed during Native's placement read.
    pub binding_resource_version: i64,
}

/// Resolves the SQL binding fence for a Native-authorized object delivery.
///
/// # Errors
///
/// Returns an error when the selected binding is missing or unsupported.
#[cfg(feature = "database")]
pub async fn delivery_binding(
    db: &crate::db::Database,
    binding_id: i64,
) -> anyhow::Result<Option<HybridDeliveryBinding>> {
    use anyhow::Context as _;

    let binding = db
        .binding(binding_id)
        .await?
        .context("delivery placement references a missing binding")?;
    if binding.is_instance_default && binding.kind == "deployment_r2" {
        return Ok(None);
    }
    anyhow::ensure!(
        !binding.is_instance_default && matches!(binding.kind.as_str(), "s3" | "r2"),
        "delivery placement uses an unsupported binding"
    );
    Ok(Some(HybridDeliveryBinding {
        binding_id,
        binding_resource_version: binding.resource_version,
    }))
}

/// Immutable object response that the Worker serves from a verified R2 snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPlannedDelivery {
    /// Planned HTTP status, either 200 or 206 for a response with a body.
    pub status: u16,
    /// Inclusive first body byte selected by Native's conditional request plan.
    pub start: u64,
    /// Inclusive final body byte selected by Native's conditional request plan.
    pub end: u64,
    /// Exact allowlisted response headers from a shared object HTTP planner.
    pub headers: BTreeMap<String, String>,
}

/// Short-lived delivery authority signed by the Native origin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridDeliveryGrant {
    /// Grant wire version.
    pub version: u8,
    /// Deployment shared by the Worker and Native origin.
    pub deployment_id: String,
    /// The exact Worker-signed ingress request that caused authorization.
    pub request_id: String,
    /// Expiry inherited from the ingress request.
    pub expires_at: i64,
    /// Exact physical object and response classification.
    pub target: HybridDeliveryTarget,
}

/// Native's size bound for an authorized cache ticket before reading client bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCacheUploadPreflight {
    /// Exact size reserved by the authorized cache upload ticket.
    pub expected_size: u64,
}

/// Metadata sent to Native before the Worker writes an admitted cache object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCacheUploadAdmissionRequest {
    /// Exact number of client body bytes retained at the Worker.
    pub size: u64,
    /// Lowercase SHA-256 of those bytes, computed beside R2.
    pub sha256: String,
    /// Closed storage-side parse result for a narinfo; never its original text.
    pub projection: Option<projection::HybridNarinfoProjection>,
}

/// Native's decision for one exact Worker-side cache PUT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCacheUploadAdmission {
    /// Full deployment R2 key from the selected SQL placement when writable.
    pub object_key: Option<String>,
    /// Whether an identical ticket already completed and needs no new PUT.
    pub completed: bool,
}

/// Evidence echoed after the Worker has attempted its R2 PUT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCacheUploadCompletionRequest {
    /// Declared object size retained by the Worker.
    pub size: u64,
    /// Lowercase SHA-256 computed over the client body.
    pub sha256: String,
}

/// Body limit for one authorized cache multipart part at the Worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCachePartPreflight {
    /// Maximum accepted bytes for the selected active ticket.
    pub maximum_part_bytes: u64,
    /// Client-declared final object size reserved on the multipart ticket.
    #[serde(default)]
    pub declared_object_bytes: u64,
    /// Bytes already durably admitted across prior parts for this ticket.
    #[serde(default)]
    pub prior_uploaded_bytes: u64,
}

/// Byte identity computed by the Worker before admitting an R2 part write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCachePartAdmissionRequest {
    /// Exact number of client bytes held beside R2.
    pub size: u64,
    /// Lowercase SHA-256 of those bytes.
    pub sha256: String,
}

/// Native's SQL-fenced target for one exact cache multipart part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCachePartAdmission {
    /// Full object key within the deployment R2 bucket.
    pub object_key: String,
    /// Opaque R2 multipart upload identity persisted in the ticket.
    pub backend_upload_id: String,
    /// Existing confirmed part tag for an identical retry.
    pub confirmed_etag: Option<String>,
}

/// R2 part tag returned to Native for a previously admitted byte identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridCachePartCompletionRequest {
    /// Exact admitted part length.
    pub size: u64,
    /// Lowercase SHA-256 admitted before R2 upload.
    pub sha256: String,
    /// Opaque provider tag returned by the R2 part operation.
    pub etag: String,
}

/// Native's frozen admission for one OCI chunk written beside deployment R2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridOciChunkAdmission {
    /// Separately signed real OCI admission for an accepted external writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external:
        Option<crate::storage_authority::external_object::oci::admission::ExternalOciStagePermit>,
    /// Upload row version that the chunk completion must compare and advance.
    pub upload_resource_version: i64,
    /// Current contiguous byte count before this chunk.
    pub offset: u64,
    /// Zero-based ordinal assigned to this attempt.
    pub ordinal: u32,
    /// Largest body the Worker may accept for this attempt.
    pub maximum_chunk_bytes: u64,
    /// Exact staging placement selected by Native.
    pub placement_id: i64,
    /// Frozen staging placement revision.
    pub placement_resource_version: i64,
    /// Storage binding used by the selected placement.
    pub binding_id: i64,
    /// Immutable binding write revision for this chunk.
    pub binding_write_revision: i64,
    /// Placement prefix in the deployment R2 bucket.
    pub placement_prefix: String,
    /// Attempt-unique path relative to the staging placement.
    pub staging_object_key: String,
    /// Portable SHA-256 state before the Worker reads the chunk.
    pub sha256_state: crate::db::OciSha256State,
}

/// Worker evidence for completing one admitted OCI chunk in Native SQL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridOciChunkCompletionRequest {
    /// Admission returned for this exact upload attempt.
    pub admission: HybridOciChunkAdmission,
    /// Number of client bytes written to the staging object.
    pub byte_size: u64,
    /// Lowercase SHA-256 of this chunk's bytes.
    pub chunk_sha256: String,
    /// Resumable SHA-256 state after these bytes.
    pub next_sha256_state: crate::db::OciSha256State,
}

/// One SQL-fenced R2 destination for a declared publication object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationUploadPlacement {
    /// Required placement identity.
    pub placement_id: i64,
    /// Frozen placement resource version.
    pub placement_resource_version: i64,
    /// Selected deployment R2 binding identity.
    pub binding_id: i64,
    /// Frozen binding resource version.
    pub binding_resource_version: i64,
    /// Full object key in the deployment R2 bucket.
    pub object_key: String,
    /// Companion pack key for a Git pack index, when required.
    pub companion_pack_key: Option<String>,
}

/// Native's authorized destinations and expected identity for one Worker PUT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationUploadAdmission {
    /// Surface-relative path from the frozen publication manifest.
    pub path: String,
    /// Exact expected byte size from the frozen manifest.
    pub size: i64,
    /// Exact expected lowercase SHA-256 from the frozen manifest.
    pub sha256: String,
    /// Every required R2 placement to write and verify.
    pub placements: Vec<HybridPublicationUploadPlacement>,
}

/// Evidence returned after the Worker has attempted every admitted R2 PUT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationUploadCompletionRequest {
    /// Exact number of bytes retained by the Worker.
    pub size: u64,
    /// SHA-256 computed over the client body.
    pub sha256: String,
    /// Complete admitted placement identities, echoed for Native revalidation.
    pub placements: Vec<HybridPublicationUploadPlacement>,
}

/// Native's exact publication part shape before Worker reads its body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationPartPreflight {
    /// Required size of this numbered part.
    pub expected_part_size: u64,
    /// Contiguous byte count before this part.
    pub prior_hashed_size: u64,
    /// Portable SHA-256 state before this part.
    pub sha256_state: String,
    /// Expected complete object digest from the frozen publication manifest.
    pub expected_sha256: String,
    /// Whether this part ends the complete object.
    pub final_part: bool,
}

/// Worker-computed byte and digest progress for one publication part claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationPartAdmissionRequest {
    /// Exact client bytes retained beside R2.
    pub size: u64,
    /// Lowercase SHA-256 of this part's bytes.
    pub body_sha256: String,
    /// Byte count observed in preflight before this part.
    pub prior_hashed_size: u64,
    /// Portable SHA-256 state after these bytes.
    pub next_sha256_state: String,
}

/// One SQL-frozen R2 multipart upload to receive a publication part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationPartDestination {
    /// Required placement identity.
    pub placement_id: i64,
    /// Full key within the deployment R2 bucket.
    pub object_key: String,
    /// Opaque R2 multipart identity persisted in Native SQL.
    pub backend_upload_id: String,
}

/// Native's exclusive claim for one publication multipart part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationPartAdmission {
    /// SQL claim token required to commit provider part tags.
    pub claim_token: String,
    /// Every required R2 placement, ordered by placement identity.
    pub destinations: Vec<HybridPublicationPartDestination>,
}

/// Provider tag for one required publication placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationPartTag {
    /// Required placement identity.
    pub placement_id: i64,
    /// R2 tag returned by the part upload.
    pub etag: String,
}

/// Worker evidence after writing every placement for one claimed part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicationPartCompletionRequest {
    /// Admission whose exclusive SQL claim owns these provider tags.
    pub admission: HybridPublicationPartAdmission,
    /// Exact body size admitted before writing to R2.
    pub size: u64,
    /// Exact part digest admitted before writing to R2.
    pub body_sha256: String,
    /// Byte count before this part.
    pub prior_hashed_size: u64,
    /// Portable SHA-256 state after this part.
    pub next_sha256_state: String,
    /// One provider tag for every admitted destination.
    pub placements: Vec<HybridPublicationPartTag>,
}

/// Verification failures for a hybrid ingress assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HybridIngressError {
    /// The service credential is too short for a production HMAC key.
    #[error("hybrid ingress key must contain at least 32 bytes")]
    WeakKey,
    /// The compact assertion or its fields are malformed.
    #[error("hybrid ingress assertion is malformed")]
    Malformed,
    /// The signature does not authenticate the payload.
    #[error("hybrid ingress signature is invalid")]
    InvalidSignature,
    /// The assertion is expired, premature, or excessively long-lived.
    #[error("hybrid ingress assertion is outside its validity window")]
    InvalidTime,
    /// The assertion names a different deployment or HTTP request.
    #[error("hybrid ingress assertion does not match the request")]
    RequestMismatch,
    /// The assertion carries a stale or mismatched deployment incarnation (`RUN-14`).
    #[error("hybrid ingress assertion deployment incarnation does not match the origin")]
    IncarnationMismatch,
}

/// Signs and verifies requests from one configured hybrid ingress trust domain.
///
/// Always signs outgoing assertions and delivery grants with the primary key,
/// while verification accepts signatures produced by either the primary key or
/// any retained `previous_keys` so secret rotation rolls out without downtime.
#[derive(Clone)]
pub struct HybridIngressKey {
    bytes: Vec<u8>,
    previous_keys: Vec<Vec<u8>>,
}

impl std::fmt::Debug for HybridIngressKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HybridIngressKey")
            .field("bytes", &"[REDACTED]")
            .field("previous_key_count", &self.previous_keys.len())
            .finish()
    }
}

impl HybridIngressKey {
    /// Creates a signer and verifier from one deployment secret.
    ///
    /// # Errors
    ///
    /// Returns an error when the secret contains fewer than 32 bytes.
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self, HybridIngressError> {
        let bytes = bytes.as_ref();
        if bytes.len() < 32 {
            return Err(HybridIngressError::WeakKey);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            previous_keys: Vec::new(),
        })
    }

    /// Creates a signer and verifier from a UTF-8 secret, trimming accidental
    /// trailing CR/LF line endings so Worker secrets and mounted secret files
    /// agree consistently.
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::WeakKey`] when the trimmed secret contains
    /// fewer than 32 bytes.
    pub fn from_utf8_secret(raw: &str) -> Result<Self, HybridIngressError> {
        Self::new(raw.trim_end_matches(['\r', '\n']).as_bytes())
    }

    /// Adds a previous verification-only key for zero-downtime secret rotation.
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::WeakKey`] when the previous key contains
    /// fewer than 32 bytes.
    pub fn with_previous(mut self, previous: impl AsRef<[u8]>) -> Result<Self, HybridIngressError> {
        let previous = previous.as_ref();
        if previous.len() < 32 {
            return Err(HybridIngressError::WeakKey);
        }
        if previous != self.bytes.as_slice()
            && !self
                .previous_keys
                .iter()
                .any(|existing| existing.as_slice() == previous)
        {
            self.previous_keys.push(previous.to_vec());
        }
        Ok(self)
    }

    /// Adds a previous UTF-8 verification-only key, trimming trailing CR/LF.
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::WeakKey`] when the trimmed key contains
    /// fewer than 32 bytes.
    pub fn with_previous_utf8(self, raw: &str) -> Result<Self, HybridIngressError> {
        self.with_previous(raw.trim_end_matches(['\r', '\n']).as_bytes())
    }

    /// Creates a multi-key signer and verifier that signs with `primary` and
    /// verifies against `primary` followed by every key in `previous`.
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::WeakKey`] when `primary` or any entry in
    /// `previous` contains fewer than 32 bytes.
    pub fn with_previous_keys<P, I>(
        primary: impl AsRef<[u8]>,
        previous: I,
    ) -> Result<Self, HybridIngressError>
    where
        P: AsRef<[u8]>,
        I: IntoIterator<Item = P>,
    {
        let mut key = Self::new(primary)?;
        for prev in previous {
            let prev = prev.as_ref();
            if prev.len() < 32 {
                return Err(HybridIngressError::WeakKey);
            }
            if prev != key.bytes.as_slice()
                && !key.previous_keys.iter().any(|k| k.as_slice() == prev)
            {
                key.previous_keys.push(prev.to_vec());
            }
        }
        Ok(key)
    }

    /// Parses one primary key and optional previous verification key(s) from
    /// raw secret bytes (single secret, comma-separated UTF-8 secrets, or
    /// newline-separated UTF-8 secrets).
    ///
    /// Raw binary single-key secrets (32+ bytes) remain fully supported even if
    /// they happen to contain comma or newline bytes: multi-key splitting only
    /// applies when the entire input is valid UTF-8 and every separated token
    /// is at least 32 bytes of printable non-whitespace ASCII.
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::WeakKey`] when any parsed key contains
    /// fewer than 32 bytes.
    pub fn from_keyring_bytes(raw: &[u8]) -> Result<Self, HybridIngressError> {
        if let Some((primary, rest)) = parse_multi_key_text(raw) {
            return Self::with_previous_keys(primary, rest);
        }
        Self::new(raw)
    }

    /// Combines a primary key payload (single key or multi-key list) with an
    /// optional secondary previous-key payload (single key or multi-key list).
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::WeakKey`] when any primary or previous key
    /// contains fewer than 32 bytes.
    pub fn from_primary_and_optional_previous(
        primary_raw: &[u8],
        previous_raw: Option<&[u8]>,
    ) -> Result<Self, HybridIngressError> {
        let mut key = Self::from_keyring_bytes(primary_raw)?;
        if let Some(prev_raw) = previous_raw {
            let extra = if let Some((first, rest)) = parse_multi_key_text(prev_raw) {
                let mut all = Vec::with_capacity(1 + rest.len());
                all.push(first);
                all.extend(rest);
                all
            } else {
                vec![prev_raw]
            };
            for prev in extra {
                if prev.len() < 32 {
                    return Err(HybridIngressError::WeakKey);
                }
                if prev != key.bytes.as_slice()
                    && !key
                        .previous_keys
                        .iter()
                        .any(|existing| existing.as_slice() == prev)
                {
                    key.previous_keys.push(prev.to_vec());
                }
            }
        }
        Ok(key)
    }

    /// Returns the number of retained previous verification keys.
    #[must_use]
    pub fn previous_key_count(&self) -> usize {
        self.previous_keys.len()
    }

    /// Verifies a compact HMAC-SHA256 envelope against the primary key and, on
    /// [`HybridIngressError::InvalidSignature`], falls back across retained
    /// `previous_keys`.
    pub(crate) fn verify_compact_bounded(
        &self,
        compact: &str,
        max_payload_bytes: usize,
    ) -> Result<Vec<u8>, HybridIngressError> {
        match aos_crypto::envelope::verify_hmac_sha256_compact_bounded(
            &self.bytes,
            compact,
            max_payload_bytes,
        )
        .map_err(map_envelope_error)
        {
            Ok(payload) => Ok(payload),
            Err(HybridIngressError::InvalidSignature) => {
                for prev in &self.previous_keys {
                    match aos_crypto::envelope::verify_hmac_sha256_compact_bounded(
                        prev,
                        compact,
                        max_payload_bytes,
                    )
                    .map_err(map_envelope_error)
                    {
                        Ok(payload) => return Ok(payload),
                        Err(HybridIngressError::InvalidSignature) => continue,
                        Err(error) => return Err(error),
                    }
                }
                Err(HybridIngressError::InvalidSignature)
            }
            Err(error) => Err(error),
        }
    }

    /// Verifies a domain-separated compact HMAC-SHA256 envelope against the
    /// primary key and, on [`HybridIngressError::InvalidSignature`], falls back
    /// across retained `previous_keys`.
    pub(crate) fn verify_compact_domain_bounded(
        &self,
        domain: &[u8],
        compact: &str,
        max_compact_bytes: Option<usize>,
        max_payload_bytes: Option<usize>,
    ) -> Result<Vec<u8>, HybridIngressError> {
        match aos_crypto::envelope::verify_hmac_sha256_compact_domain_bounded(
            &self.bytes,
            domain,
            compact,
            max_compact_bytes,
            max_payload_bytes,
        )
        .map_err(map_envelope_error)
        {
            Ok(payload) => Ok(payload),
            Err(HybridIngressError::InvalidSignature) => {
                for prev in &self.previous_keys {
                    match aos_crypto::envelope::verify_hmac_sha256_compact_domain_bounded(
                        prev,
                        domain,
                        compact,
                        max_compact_bytes,
                        max_payload_bytes,
                    )
                    .map_err(map_envelope_error)
                    {
                        Ok(payload) => return Ok(payload),
                        Err(HybridIngressError::InvalidSignature) => continue,
                        Err(error) => return Err(error),
                    }
                }
                Err(HybridIngressError::InvalidSignature)
            }
            Err(error) => Err(error),
        }
    }

    /// Signs one fully populated request assertion.
    ///
    /// # Errors
    ///
    /// Returns an error if the assertion is malformed or cannot be encoded.
    pub fn sign(&self, assertion: &HybridIngressAssertion) -> Result<String, HybridIngressError> {
        validate_assertion(assertion)?;
        let payload = serde_json::to_vec(assertion).map_err(|_| HybridIngressError::Malformed)?;
        aos_crypto::envelope::sign_hmac_sha256_compact(&self.bytes, &payload)
            .map_err(map_envelope_error)
    }

    /// Verifies a signed assertion against the received origin request.
    ///
    /// `path_and_query` is the raw URI component received by Native, and
    /// `body` is the exact bounded body that will enter its router.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, unauthenticated, stale, or mismatched
    /// assertions.
    pub fn verify(
        &self,
        compact: &str,
        deployment_id: &str,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        now: i64,
    ) -> Result<HybridIngressAssertion, HybridIngressError> {
        let assertion =
            self.authenticate_request(compact, deployment_id, method, path_and_query, now)?;
        if assertion.body_sha256 != hex::encode(Sha256::digest(body)) {
            return Err(HybridIngressError::RequestMismatch);
        }
        Ok(assertion)
    }

    /// Verifies a signed assertion against both the received origin request and
    /// the current durable `expected_incarnation` (`RUN-14`).
    ///
    /// # Errors
    ///
    /// Returns [`HybridIngressError::IncarnationMismatch`] when the envelope's
    /// effective incarnation differs from `expected_incarnation`, or any error
    /// returned by [`Self::verify`].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_incarnation(
        &self,
        compact: &str,
        deployment_id: &str,
        expected_incarnation: u64,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        now: i64,
    ) -> Result<HybridIngressAssertion, HybridIngressError> {
        let assertion = self.verify(compact, deployment_id, method, path_and_query, body, now)?;
        if assertion.effective_incarnation() != expected_incarnation {
            return Err(HybridIngressError::IncarnationMismatch);
        }
        Ok(assertion)
    }

    /// Authenticates routing facts before Native reads the request body.
    ///
    /// This validates the MAC, request identity and clock window. It does not
    /// authenticate received body bytes; callers must subsequently call
    /// [`Self::verify`] before invoking an application handler.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, unauthenticated, stale or mismatched
    /// assertions. The encoded assertion is bounded before decoding.
    pub fn authenticate_request(
        &self,
        compact: &str,
        deployment_id: &str,
        method: &str,
        path_and_query: &str,
        now: i64,
    ) -> Result<HybridIngressAssertion, HybridIngressError> {
        let payload = self.verify_compact_bounded(compact, 16 * 1024)?;

        let assertion: HybridIngressAssertion =
            serde_json::from_slice(&payload).map_err(|_| HybridIngressError::Malformed)?;
        validate_assertion(&assertion)?;
        if assertion.issued_at > now.saturating_add(FUTURE_SKEW_SECONDS)
            || assertion.expires_at < now
            || assertion.expires_at < assertion.issued_at
            || assertion.expires_at.saturating_sub(assertion.issued_at)
                > max_assertion_lifetime_secs(&assertion.method, &assertion.path_and_query)
        {
            return Err(HybridIngressError::InvalidTime);
        }
        if assertion.deployment_id != deployment_id
            || assertion.method != method
            || assertion.path_and_query != path_and_query
        {
            return Err(HybridIngressError::RequestMismatch);
        }
        Ok(assertion)
    }

    /// Signs one Native-authorized R2 delivery for the verified ingress request.
    ///
    /// # Errors
    ///
    /// Returns an error if the target is malformed or cannot be encoded.
    pub fn sign_delivery(
        &self,
        assertion: &HybridIngressAssertion,
        target: HybridDeliveryTarget,
    ) -> Result<String, HybridIngressError> {
        validate_assertion(assertion)?;
        if !matches!(assertion.method.as_str(), "GET" | "HEAD") {
            return Err(HybridIngressError::RequestMismatch);
        }
        validate_delivery_target(&target)?;
        let grant = HybridDeliveryGrant {
            version: 1,
            deployment_id: assertion.deployment_id.clone(),
            request_id: assertion.request_id.clone(),
            expires_at: assertion.expires_at,
            target,
        };
        let payload = serde_json::to_vec(&grant).map_err(|_| HybridIngressError::Malformed)?;
        aos_crypto::envelope::sign_hmac_sha256_compact_domain(
            &self.bytes,
            b"aos-hybrid-delivery-v1\0",
            &payload,
        )
        .map_err(map_envelope_error)
    }

    /// Verifies a Native delivery grant against this exact Worker request.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, forged, expired, or mismatched grants.
    pub fn verify_delivery(
        &self,
        compact: &str,
        assertion: &HybridIngressAssertion,
        now: i64,
    ) -> Result<HybridDeliveryTarget, HybridIngressError> {
        if !matches!(assertion.method.as_str(), "GET" | "HEAD") {
            return Err(HybridIngressError::RequestMismatch);
        }
        let payload = self.verify_compact_domain_bounded(
            b"aos-hybrid-delivery-v1\0",
            compact,
            None,
            Some(4096),
        )?;

        let grant: HybridDeliveryGrant =
            serde_json::from_slice(&payload).map_err(|_| HybridIngressError::Malformed)?;
        validate_delivery_target(&grant.target)?;
        if grant.version != 1
            || grant.deployment_id != assertion.deployment_id
            || grant.request_id != assertion.request_id
        {
            return Err(HybridIngressError::RequestMismatch);
        }
        if grant.expires_at != assertion.expires_at || grant.expires_at < now {
            return Err(HybridIngressError::InvalidTime);
        }
        Ok(grant.target)
    }
}

fn validate_delivery_target(target: &HybridDeliveryTarget) -> Result<(), HybridIngressError> {
    if target.object_key.is_empty()
        || target
            .external_binding
            .as_ref()
            .is_some_and(|binding| binding.binding_id <= 0 || binding.binding_resource_version <= 0)
        || target.object_key.len() > 2048
        || target.object_key.starts_with('/')
        || target
            .object_key
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || target
            .object_key
            .bytes()
            .any(|byte| byte.is_ascii_control())
        || aos_hub_model::delivery_http::strong_if_match_etag(&target.object_etag).is_err()
        || target.content_type.is_empty()
        || target.content_type.len() > 256
        || target.cache_control.is_empty()
        || target.cache_control.len() > 256
        || target
            .content_type
            .bytes()
            .any(|byte| byte.is_ascii_control())
        || target
            .cache_control
            .bytes()
            .any(|byte| byte.is_ascii_control())
    {
        return Err(HybridIngressError::Malformed);
    }
    if let Some(planned) = &target.planned_response {
        let length = planned
            .end
            .checked_sub(planned.start)
            .and_then(|n| n.checked_add(1));
        let valid_range = planned.start <= planned.end
            && planned.end < target.object_size
            && length.is_some_and(|length| {
                planned.headers.get("content-length") == Some(&length.to_string())
            });
        let valid_status = match planned.status {
            200 => {
                planned.start == 0
                    && planned.end.checked_add(1) == Some(target.object_size)
                    && !planned.headers.contains_key("content-range")
            }
            206 => {
                planned.headers.get("content-range")
                    == Some(&format!(
                        "bytes {}-{}/{}",
                        planned.start, planned.end, target.object_size
                    ))
            }
            _ => false,
        };
        let valid_headers = planned.headers.len() <= 12
            && planned.headers.get("content-type") == Some(&target.content_type)
            && planned.headers.get("cache-control") == Some(&target.cache_control)
            && planned
                .headers
                .get("accept-ranges")
                .is_some_and(|value| value == "bytes")
            && planned.headers.iter().all(|(name, value)| {
                matches!(
                    name.as_str(),
                    "accept-ranges"
                        | "cache-control"
                        | "content-type"
                        | "content-disposition"
                        | "content-length"
                        | "content-range"
                        | "docker-content-digest"
                        | "docker-distribution-api-version"
                        | "etag"
                        | "repr-digest"
                        | "vary"
                        | "x-aos-sha256"
                        | "x-content-type-options"
                ) && value.len() <= 512
                    && !value.bytes().any(|byte| byte.is_ascii_control())
            });
        if target.producer_document || !valid_range || !valid_status || !valid_headers {
            return Err(HybridIngressError::Malformed);
        }
    }
    Ok(())
}

fn validate_assertion(assertion: &HybridIngressAssertion) -> Result<(), HybridIngressError> {
    if assertion.version != 1
        || assertion.deployment_id.is_empty()
        || assertion.deployment_id.len() > 128
        || assertion.upload_phase.as_ref().is_some_and(|phase| {
            phase.is_empty()
                || phase.len() > 32
                || !phase
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        })
        || assertion.request_id.is_empty()
        || assertion.request_id.len() > 128
        || assertion.scheme != "https"
        || assertion.method.is_empty()
        || assertion.method.len() > 16
        || !assertion
            .method
            .bytes()
            .all(|byte| byte.is_ascii_uppercase())
        || !assertion.path_and_query.starts_with('/')
        || assertion.path_and_query.len() > 8192
        || assertion.body_sha256.len() != 64
        || !assertion
            .body_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || assertion.client_ip.parse::<IpAddr>().is_err()
        || assertion.authority.is_empty()
        || assertion.authority.contains('@')
        || assertion.authority.contains('/')
        || assertion.authority.contains('?')
        || assertion.authority.contains('#')
        || assertion.authority.bytes().any(|b| b.is_ascii_whitespace())
        || url::Url::parse(&format!("https://{}", assertion.authority))
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_owned))
            .is_none()
    {
        return Err(HybridIngressError::Malformed);
    }
    Ok(())
}

/// Decodes recorded ingress shape without authenticating it or checking current time.
///
/// Observation tooling must independently join the exact captured bytes with
/// successful authenticated handler evidence. This returns no permission proof.
///
/// # Errors
/// Returns an error for noncanonical framing, excessive bytes or invalid intrinsic shape.
pub fn decode_hybrid_ingress_observation(
    compact: &str,
) -> Result<HybridIngressAssertion, HybridIngressError> {
    let (_, bytes, _) = decode_compact_frame(compact, 16 * 1024)?;
    let request: HybridIngressAssertion =
        serde_json::from_slice(&bytes).map_err(|_| HybridIngressError::Malformed)?;
    validate_assertion(&request)?;
    validate_intrinsic_lifetime(&request)?;
    Ok(request)
}

fn validate_intrinsic_lifetime(request: &HybridIngressAssertion) -> Result<(), HybridIngressError> {
    if request.expires_at < request.issued_at
        || request.expires_at.saturating_sub(request.issued_at)
            > max_assertion_lifetime_secs(&request.method, &request.path_and_query)
    {
        return Err(HybridIngressError::InvalidTime);
    }
    Ok(())
}

fn decode_compact_frame(
    compact: &str,
    maximum: usize,
) -> Result<(&str, Vec<u8>, [u8; 32]), HybridIngressError> {
    let parts = aos_crypto::envelope::decode_compact_unverified(compact, Some(maximum))
        .map_err(map_envelope_error)?;
    Ok((parts.payload_encoded, parts.payload, parts.mac))
}

fn parse_multi_key_text(raw: &[u8]) -> Option<(&[u8], Vec<&[u8]>)> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let is_token = |segment: &str| {
        segment.len() >= 32
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b',')
    };
    let parts: Vec<&str> = if text.contains(',') {
        text.split(',').map(str::trim).collect()
    } else if text.contains('\n') {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect()
    } else {
        return None;
    };
    if parts.len() < 2 || !parts.iter().all(|part| is_token(part)) {
        return None;
    }
    let primary = parts[0].as_bytes();
    let previous = parts[1..].iter().map(|part| part.as_bytes()).collect();
    Some((primary, previous))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_filter_preserves_application_authorization_inputs() {
        for name in [
            "x-aos-console-route",
            "x-aos-csrf",
            "authorization",
            "cookie",
            "origin",
        ] {
            assert!(!is_hybrid_transport_header(name), "{name}");
        }

        for name in [
            "Forwarded",
            "X-Forwarded-For",
            "x-forwarded-proto",
            HYBRID_INGRESS_HEADER,
            HYBRID_DELIVERY_HEADER,
            HYBRID_NATIVE_DURATION_HEADER,
            "x-aos-delivery-attestation",
            "x-aos-client-ip",
        ] {
            assert!(is_hybrid_transport_header(name), "{name}");
        }
    }

    #[test]
    fn oci_chunk_range_rejects_gaps_and_overflow() {
        assert!(oci_chunk_range_matches(None, 4, 4));
        assert!(oci_chunk_range_matches(Some("bytes 4-7"), 4, 4));
        assert!(!oci_chunk_range_matches(Some("bytes 3-6"), 4, 4));
        assert!(!oci_chunk_range_matches(Some("bytes 4-8"), 4, 4));
        assert!(!oci_chunk_range_matches(Some("bytes 4-7/8"), 4, 4));
        assert!(!oci_chunk_range_matches(
            Some("bytes 18446744073709551615-0"),
            u64::MAX,
            2
        ));
    }

    fn assertion() -> HybridIngressAssertion {
        HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: 100,
            expires_at: 130,
            request_id: "request-1".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "POST".into(),
            path_and_query: "/aos.hub.v1.RegistryService/List?view=all".into(),
            body_sha256: hex::encode(Sha256::digest(b"body")),
            upload_phase: None,
            client_ip: "192.0.2.4".into(),
        }
    }

    #[test]
    fn oci_final_authorization_uses_the_signed_phase_grammar() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let mut request = assertion();
        request.method = "PATCH".into();
        request.path_and_query = format!(
            "/v2/repository/blobs/uploads/upload-id?digest=sha256:{}",
            "a".repeat(64),
        );
        request.body_sha256 = body_sha256(b"");
        request.upload_phase = Some(HYBRID_OCI_FINAL_AUTHORIZATION_PHASE.into());

        let signed = key.sign(&request).unwrap();
        let verified = key
            .verify(
                &signed,
                "deployment-1",
                "PATCH",
                &request.path_and_query,
                b"",
                110,
            )
            .unwrap();
        assert_eq!(verified, request);

        request.upload_phase = Some("authorize_final".into());
        assert_eq!(key.sign(&request), Err(HybridIngressError::Malformed));
    }

    #[test]
    fn request_context_is_bound_to_method_path_body_and_deployment() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let signed = key.sign(&assertion()).unwrap();
        assert_eq!(
            key.verify(
                &signed,
                "deployment-1",
                "POST",
                "/aos.hub.v1.RegistryService/List?view=all",
                b"body",
                110,
            )
            .unwrap(),
            assertion()
        );
        assert_eq!(
            key.verify(&signed, "deployment-1", "GET", "/", b"body", 110),
            Err(HybridIngressError::RequestMismatch)
        );
        assert_eq!(
            key.verify(
                &signed,
                "deployment-1",
                "POST",
                "/aos.hub.v1.RegistryService/List?view=all",
                b"other",
                110,
            ),
            Err(HybridIngressError::RequestMismatch)
        );
        assert_eq!(
            key.verify(
                &signed,
                "deployment-2",
                "POST",
                "/aos.hub.v1.RegistryService/List?view=all",
                b"body",
                110,
            ),
            Err(HybridIngressError::RequestMismatch)
        );
        assert_eq!(
            key.verify(
                &signed,
                "deployment-1",
                "POST",
                "/aos.hub.v1.RegistryService/List?view=all",
                b"body",
                131,
            ),
            Err(HybridIngressError::InvalidTime)
        );
    }

    #[test]
    fn dual_key_rotation_and_utf8_newline_trimming() {
        let old_secret = "old-hybrid-ingress-secret-material-0001";
        let new_secret = "new-hybrid-ingress-secret-material-0002";
        let old_key = HybridIngressKey::from_utf8_secret(&format!("{old_secret}\r\n")).unwrap();
        let new_key = HybridIngressKey::from_utf8_secret(&format!("{new_secret}\n"))
            .unwrap()
            .with_previous_utf8(&format!("{old_secret}\n"))
            .unwrap();
        let stranger = HybridIngressKey::new([9; 32]).unwrap();

        let old_signed = old_key.sign(&assertion()).unwrap();
        let new_signed = new_key.sign(&assertion()).unwrap();
        let stranger_signed = stranger.sign(&assertion()).unwrap();

        assert_eq!(
            new_key
                .verify(
                    &old_signed,
                    "deployment-1",
                    "POST",
                    "/aos.hub.v1.RegistryService/List?view=all",
                    b"body",
                    110,
                )
                .unwrap(),
            assertion()
        );
        assert_eq!(
            new_key
                .verify(
                    &new_signed,
                    "deployment-1",
                    "POST",
                    "/aos.hub.v1.RegistryService/List?view=all",
                    b"body",
                    110,
                )
                .unwrap(),
            assertion()
        );
        assert_eq!(
            new_key.verify(
                &stranger_signed,
                "deployment-1",
                "POST",
                "/aos.hub.v1.RegistryService/List?view=all",
                b"body",
                110,
            ),
            Err(HybridIngressError::InvalidSignature)
        );
    }

    #[test]
    fn delivery_grant_is_bound_to_request_and_exact_object_version() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let mut request = assertion();
        request.method = "GET".into();
        let target = HybridDeliveryTarget {
            object_key: "tenant/cache/nar/abc.nar.zst".into(),
            external_binding: None,
            object_size: 42,
            object_etag: "\"r2-version\"".into(),
            content_type: "application/octet-stream".into(),
            cache_control: "public, max-age=31536000, immutable".into(),
            producer_document: false,
            planned_response: None,
        };

        let signed = key.sign_delivery(&request, target.clone()).unwrap();
        assert_eq!(key.verify_delivery(&signed, &request, 110), Ok(target));

        let mut other_request = request.clone();
        other_request.request_id = "request-2".into();
        assert_eq!(
            key.verify_delivery(&signed, &other_request, 110),
            Err(HybridIngressError::RequestMismatch)
        );
        assert_eq!(
            key.verify_delivery(&signed, &request, 131),
            Err(HybridIngressError::InvalidTime)
        );

        let mut forged = signed.into_bytes();
        forged[0] = if forged[0] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            key.verify_delivery(&String::from_utf8(forged).unwrap(), &request, 110),
            Err(HybridIngressError::InvalidSignature)
        );
    }

    #[test]
    fn external_delivery_grant_binds_the_sql_binding_version() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let mut request = assertion();
        request.method = "GET".into();
        let mut target = HybridDeliveryTarget {
            object_key: "registry/oci/blobs/sha256/abc".into(),
            external_binding: Some(HybridDeliveryBinding {
                binding_id: 17,
                binding_resource_version: 4,
            }),
            object_size: 42,
            object_etag: "\"s3-version\"".into(),
            content_type: "application/octet-stream".into(),
            cache_control: "private, no-store".into(),
            producer_document: false,
            planned_response: None,
        };

        let signed = key.sign_delivery(&request, target.clone()).unwrap();
        assert_eq!(
            key.verify_delivery(&signed, &request, 110),
            Ok(target.clone())
        );

        target
            .external_binding
            .as_mut()
            .unwrap()
            .binding_resource_version = 0;
        assert_eq!(
            key.sign_delivery(&request, target),
            Err(HybridIngressError::Malformed)
        );
    }

    #[test]
    fn delivery_grants_reject_escaped_keys_and_weak_versions() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let mut request = assertion();
        request.method = "GET".into();
        let mut target = HybridDeliveryTarget {
            object_key: "tenant/cache/nar/abc.nar.zst".into(),
            external_binding: None,
            object_size: 42,
            object_etag: "\"r2-version\"".into(),
            content_type: "application/octet-stream".into(),
            cache_control: "private, no-store".into(),
            producer_document: false,
            planned_response: None,
        };

        target.object_key = "tenant/../other/secret".into();
        assert_eq!(
            key.sign_delivery(&request, target.clone()),
            Err(HybridIngressError::Malformed)
        );
        target.object_key = "tenant/cache/nar/abc.nar.zst".into();
        target.object_etag = "W/\"weak\"".into();
        assert_eq!(
            key.sign_delivery(&request, target),
            Err(HybridIngressError::Malformed)
        );
    }

    #[test]
    fn signed_image_grant_binds_exact_range_and_safe_headers() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let mut request = assertion();
        request.method = "GET".into();
        let headers = BTreeMap::from([
            ("accept-ranges".into(), "bytes".into()),
            ("cache-control".into(), "private, no-store".into()),
            ("content-length".into(), "4".into()),
            ("content-range".into(), "bytes 4-7/42".into()),
            ("content-type".into(), "application/octet-stream".into()),
        ]);
        let mut target = HybridDeliveryTarget {
            object_key: "tenant/images/sha256/a/object.img".into(),
            external_binding: None,
            object_size: 42,
            object_etag: "\"r2-version\"".into(),
            content_type: "application/octet-stream".into(),
            cache_control: "private, no-store".into(),
            producer_document: false,
            planned_response: Some(HybridPlannedDelivery {
                status: 206,
                start: 4,
                end: 7,
                headers,
            }),
        };

        let signed = key.sign_delivery(&request, target.clone()).unwrap();
        assert_eq!(
            key.verify_delivery(&signed, &request, 110),
            Ok(target.clone())
        );

        let planned = target.planned_response.as_mut().unwrap();
        planned
            .headers
            .insert("set-cookie".into(), "session=forged".into());
        assert_eq!(
            key.sign_delivery(&request, target.clone()),
            Err(HybridIngressError::Malformed)
        );

        let planned = target.planned_response.as_mut().unwrap();
        planned.headers.remove("set-cookie");
        planned.status = 200;
        assert_eq!(
            key.sign_delivery(&request, target),
            Err(HybridIngressError::Malformed)
        );
    }

    #[test]
    fn oci_grant_preserves_distribution_headers_and_private_policy() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        let mut request = assertion();
        request.method = "GET".into();
        let digest = format!("sha256:{}", "a".repeat(64));
        let media_type = "application/vnd.oci.image.layer.v1.tar+gzip";
        let headers = BTreeMap::from([
            ("accept-ranges".into(), "bytes".into()),
            ("cache-control".into(), "private, no-store".into()),
            ("content-length".into(), "4".into()),
            ("content-range".into(), "bytes 4-7/42".into()),
            ("content-type".into(), media_type.into()),
            ("docker-content-digest".into(), digest.clone()),
            (
                "docker-distribution-api-version".into(),
                "registry/2.0".into(),
            ),
            ("etag".into(), format!("\"{digest}\"")),
            ("vary".into(), "Authorization".into()),
            ("x-content-type-options".into(), "nosniff".into()),
        ]);
        let target = HybridDeliveryTarget {
            object_key: "tenant/oci/blobs/sha256/a".into(),
            external_binding: None,
            object_size: 42,
            object_etag: "\"r2-version\"".into(),
            content_type: media_type.into(),
            cache_control: "private, no-store".into(),
            producer_document: false,
            planned_response: Some(HybridPlannedDelivery {
                status: 206,
                start: 4,
                end: 7,
                headers,
            }),
        };

        let signed = key.sign_delivery(&request, target.clone()).unwrap();
        assert_eq!(key.verify_delivery(&signed, &request, 110), Ok(target));
    }

    #[test]
    fn legacy_final_admission_bytes_remain_exact_and_completion_only_is_explicit() {
        let legacy = br#"{"external":true}"#;
        let admission: HybridOciFinalAdmission = serde_json::from_slice(legacy).unwrap();
        assert!(!admission.completion_only);
        assert_eq!(serde_json::to_vec(&admission).unwrap(), legacy);

        let completion = HybridOciFinalAdmission {
            external: true,
            completion_only: true,
        };
        let encoded = serde_json::to_vec(&completion).unwrap();
        assert_eq!(encoded, br#"{"external":true,"completion_only":true}"#);
        assert_eq!(
            serde_json::from_slice::<HybridOciFinalAdmission>(&encoded).unwrap(),
            completion
        );
        assert!(
            serde_json::from_slice::<HybridOciFinalAdmission>(
                br#"{"external":true,"completion_only":"true"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<HybridOciFinalAdmission>(
                br#"{"external":true,"completion_only":true,"provider_permission":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn hybrid_ingress_key_rotation_overlap_accepts_old_and_new_and_rejects_after_drop() {
        let old_secret = "a".repeat(64);
        let new_secret = "b".repeat(64);
        let old_only = HybridIngressKey::new(&old_secret).unwrap();
        let new_only = HybridIngressKey::new(&new_secret).unwrap();
        let overlapping = HybridIngressKey::with_previous_keys(&new_secret, [&old_secret]).unwrap();
        assert_eq!(overlapping.previous_key_count(), 1);

        let request = assertion();
        let signed_by_old = old_only.sign(&request).unwrap();
        let signed_by_new = new_only.sign(&request).unwrap();
        let signed_by_overlapping = overlapping.sign(&request).unwrap();

        // Overlapping keyring signs with primary (`new_secret`).
        assert_eq!(
            new_only.verify(
                &signed_by_overlapping,
                &request.deployment_id,
                &request.method,
                &request.path_and_query,
                b"body",
                110,
            ),
            Ok(request.clone())
        );
        assert_eq!(
            old_only.verify(
                &signed_by_overlapping,
                &request.deployment_id,
                &request.method,
                &request.path_and_query,
                b"body",
                110,
            ),
            Err(HybridIngressError::InvalidSignature)
        );

        // Overlapping keyring verifies BOTH old-signed and new-signed assertions.
        assert_eq!(
            overlapping.verify(
                &signed_by_old,
                &request.deployment_id,
                &request.method,
                &request.path_and_query,
                b"body",
                110,
            ),
            Ok(request.clone())
        );
        assert_eq!(
            overlapping.verify(
                &signed_by_new,
                &request.deployment_id,
                &request.method,
                &request.path_and_query,
                b"body",
                110,
            ),
            Ok(request.clone())
        );

        // Delivery grants also verify across rotation overlap.
        let mut get_req = request.clone();
        get_req.method = "GET".into();
        let delivery_target = HybridDeliveryTarget {
            object_key: "tenant/objects/blob".into(),
            external_binding: None,
            object_size: 16,
            object_etag: "\"etag-1\"".into(),
            content_type: "application/octet-stream".into(),
            cache_control: "private, no-store".into(),
            producer_document: false,
            planned_response: None,
        };
        let old_grant = old_only
            .sign_delivery(&get_req, delivery_target.clone())
            .unwrap();
        let new_grant = new_only
            .sign_delivery(&get_req, delivery_target.clone())
            .unwrap();
        assert_eq!(
            overlapping.verify_delivery(&old_grant, &get_req, 110),
            Ok(delivery_target.clone())
        );
        assert_eq!(
            overlapping.verify_delivery(&new_grant, &get_req, 110),
            Ok(delivery_target)
        );

        // Once the old key is dropped, old-signed tokens and grants fail closed.
        assert_eq!(
            new_only.verify(
                &signed_by_old,
                &request.deployment_id,
                &request.method,
                &request.path_and_query,
                b"body",
                110,
            ),
            Err(HybridIngressError::InvalidSignature)
        );
        assert_eq!(
            new_only.verify_delivery(&old_grant, &get_req, 110),
            Err(HybridIngressError::InvalidSignature)
        );

        // Comma-separated, newline-separated, secondary-file, and raw binary key parsing.
        let comma =
            HybridIngressKey::from_keyring_bytes(format!("{new_secret},{old_secret}").as_bytes())
                .unwrap();
        assert_eq!(comma.previous_key_count(), 1);
        assert!(
            comma
                .verify(
                    &signed_by_old,
                    &request.deployment_id,
                    &request.method,
                    &request.path_and_query,
                    b"body",
                    110,
                )
                .is_ok()
        );

        let lines = HybridIngressKey::from_keyring_bytes(
            format!("{new_secret}\n{old_secret}\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(lines.previous_key_count(), 1);
        assert!(
            lines
                .verify(
                    &signed_by_old,
                    &request.deployment_id,
                    &request.method,
                    &request.path_and_query,
                    b"body",
                    110,
                )
                .is_ok()
        );

        let combined = HybridIngressKey::from_primary_and_optional_previous(
            new_secret.as_bytes(),
            Some(old_secret.as_bytes()),
        )
        .unwrap();
        assert_eq!(combined.previous_key_count(), 1);
        assert!(
            combined
                .verify(
                    &signed_by_old,
                    &request.deployment_id,
                    &request.method,
                    &request.path_and_query,
                    b"body",
                    110,
                )
                .is_ok()
        );

        // Raw 32-byte binary secret containing `,` and `\n` stays a single key.
        let mut binary_secret = [0x42u8; 32];
        binary_secret[5] = b',';
        binary_secret[12] = b'\n';
        let raw_bin = HybridIngressKey::from_keyring_bytes(&binary_secret).unwrap();
        assert_eq!(raw_bin.previous_key_count(), 0);

        // Weak previous key is rejected.
        assert_eq!(
            HybridIngressKey::with_previous_keys(&new_secret, ["too-short"]).unwrap_err(),
            HybridIngressError::WeakKey
        );
    }

    #[test]
    fn heavy_publication_control_rpcs_allow_120s_assertion_window_while_other_routes_keep_30s() {
        let key = HybridIngressKey::new([7; 32]).unwrap();
        for path in [
            "/aos.hub.v1.PublishService/CommitRegistryPublication",
            "/aos.hub.v1.PublishService/SealRegistryPublicationManifest",
            "/aos.hub.v1.PublishService/BeginRegistryPublicationManifest",
            "/aos.hub.v1.PublishService/PublishReleaseTimestamp",
            "/aos.hub.v1.PublishService/FinalizeStagedRelease",
            "/aos.hub.v1.DirectUploadService/CompleteBatch",
        ] {
            let mut long_req = assertion();
            long_req.method = "POST".into();
            long_req.path_and_query = path.into();
            long_req.issued_at = 1_000;
            long_req.expires_at = 1_120;
            let signed = key.sign(&long_req).unwrap();
            assert_eq!(
                key.verify(&signed, "deployment-1", "POST", path, b"body", 1_100),
                Ok(long_req.clone()),
                "heavy publication RPC {path} must accept a 120s assertion"
            );

            let mut too_long = long_req;
            too_long.expires_at = 1_121;
            let signed_too_long = key.sign(&too_long).unwrap();
            assert_eq!(
                key.verify(
                    &signed_too_long,
                    "deployment-1",
                    "POST",
                    path,
                    b"body",
                    1_100
                ),
                Err(HybridIngressError::InvalidTime),
                "heavy publication RPC {path} must reject lifetimes above 120s"
            );
        }

        // Ordinary routes remain capped at 30s.
        let mut ordinary = assertion();
        ordinary.issued_at = 1_000;
        ordinary.expires_at = 1_031;
        let signed = key.sign(&ordinary).unwrap();
        assert_eq!(
            key.verify(
                &signed,
                "deployment-1",
                "POST",
                &ordinary.path_and_query,
                b"body",
                1_010
            ),
            Err(HybridIngressError::InvalidTime)
        );
    }
}
