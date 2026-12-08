//! Private Native and physical-guard contracts of inline Visibility pointers.
//!
//! An inline batch replaces the staged lifecycle with two Native controls and
//! one conditional provider write per pointer and placement:
//!
//! ```text
//! Worker -> Native   InlineAuthorize { intents }      -> admissions + signed permissions
//! Worker -> guard    permission + exact bytes         -> conditional PUT -> signed receipt
//! Worker -> Native   InlineCommit { signed receipts } -> committed statuses
//! ```
//!
//! Three keys authenticate the exchange. The storage-work key signs the private
//! control envelopes and each Native permission; the physical guard key signs
//! each guard receipt. Every signature uses its own domain, so no message can
//! be replayed as another. A permission names the destination condition Native
//! last committed: the provider write succeeds only if the destination still
//! matches it, and otherwise the pointer fails closed to the staged lifecycle.
//!
//! ```json
//! {"kind":"match","etag":"\"6f1e...\""}
//! ```

use anyhow::{ensure, Context as _, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::storage_work::StorageWorkKey;

use super::*;

const REQUEST_DOMAIN: &[u8] = b"aos.direct-upload.inline-request.v1\0";
const REPLY_DOMAIN: &[u8] = b"aos.direct-upload.inline-reply.v1\0";
const PERMISSION_DOMAIN: &[u8] = b"aos.direct-upload.inline-permission.v1\0";
const RECEIPT_DOMAIN: &[u8] = b"aos.direct-upload.inline-receipt.v1\0";
const ADMISSION_DOMAIN: &[u8] = b"aos.direct-upload.inline-admission.v1\0";
const OPERATION_DOMAIN: &[u8] = b"aos.direct-upload.inline-operation.v1\0";

/// Exact public path of an inline pointer batch.
pub const DIRECT_INLINE_PUBLIC_PATH: &str = "/aos.hub.v1.DirectUploadService/PublishInlineBatch";

/// Destination identity Native last committed for one placement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DirectInlineCondition {
    /// Native records no copy; the write requires `If-None-Match: *`.
    Absent {},
    /// Native records this present copy; the write requires `If-Match`.
    Match {
        /// Exact strong ETag of the committed copy, including quotes.
        etag: String,
    },
}

/// Native authorization of one conditional write to one placement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlinePermission {
    /// Deployment audience.
    pub deployment_id: String,
    /// Retained inline original.
    pub session: DirectSessionRef,
    /// Stable client operation of the original.
    pub client_operation_id: String,
    /// Domain-separated digest of the exact retained admission.
    pub admission_digest: String,
    /// Required destination authorized by this permission.
    pub placement_id: WireInteger,
    /// Condition first issued for this original and placement; replays keep it.
    pub condition: DirectInlineCondition,
    /// Exclusive deadline, clipped to the request window and admission horizon.
    pub expires_at: WireInteger,
}

/// Permission and its storage-work HMAC under the inline permission domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectSignedInlinePermission {
    /// Exact authorized write.
    pub permission: DirectInlinePermission,
    /// Lowercase hexadecimal HMAC of the canonical permission.
    pub signature: String,
}

/// Physical guard acknowledgement of one positively applied conditional write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlineReceipt {
    /// Deployment audience.
    pub deployment_id: String,
    /// Inline original that authorized the write.
    pub session: DirectSessionRef,
    /// Digest of the exact admission the guard validated.
    pub admission_digest: String,
    /// Destination written.
    pub placement_id: WireInteger,
    /// Stable guard effect operation of this original and placement.
    pub operation_id: String,
    /// Digest of the exact signed permission that authorized the write.
    pub permission_digest: String,
    /// SHA-256 the guard computed over the exact bytes it wrote.
    pub sha256: String,
    /// Exact number of bytes written.
    pub byte_size: WireInteger,
    /// Strong provider ETag of the written object.
    pub final_etag: String,
    /// Provider object version when the provider reports one.
    pub provider_version: Option<String>,
}

/// Receipt and its physical guard HMAC under the inline receipt domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectSignedInlineReceipt {
    /// Exact positive write.
    pub receipt: DirectInlineReceipt,
    /// Lowercase hexadecimal HMAC of the canonical receipt.
    pub signature: String,
}

/// Private Native phase of an inline batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DirectInlineLogicalRequest {
    /// Admits originals and signs one permission per required placement.
    Authorize {
        /// Declarations whose bytes the Worker already hashed.
        intents: Vec<DirectUploadIntent>,
    },
    /// Commits originals whose every placement has a signed guard receipt.
    Commit {
        /// Signed receipts, grouped by original in caller order.
        receipts: Vec<DirectSignedInlineReceipt>,
    },
}

impl DirectInlineLogicalRequest {
    /// Returns the private upload-phase header value selected by this arm.
    #[must_use]
    pub const fn phase(&self) -> &'static str {
        match self {
            Self::Authorize { .. } => "inline-authorize",
            Self::Commit { .. } => "inline-commit",
        }
    }
}

/// Signed private request correlated with the public inline batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlineRequestEnvelope {
    /// Original public request correlation and audience.
    pub context: DirectRequestContext,
    /// Exact private phase.
    pub request: DirectInlineLogicalRequest,
}

/// Native reply to an inline phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlineLogicalReply {
    /// Authorize only: retained admissions of the permitted originals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admissions: Vec<DirectUploadAdmission>,
    /// Authorize only: one signed permission per permitted original and placement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<DirectSignedInlinePermission>,
    /// Current statuses; Commit reports committed originals here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<DirectSessionStatus>,
    /// Independent per-item refusals keyed by client operation or session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<DirectItemError>,
}

/// Signed Native reply correlated with the exact request context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectInlineReplyEnvelope {
    /// Unchanged context of the authenticated request.
    pub context: DirectRequestContext,
    /// Exact reply.
    pub reply: DirectInlineLogicalReply,
}

impl DirectInlineRequestEnvelope {
    /// Checks the authenticated private transport against the signed context.
    ///
    /// The Worker forwards the original public method, path and authority with
    /// the private phase header. Each must equal the signed context and the
    /// signed request arm, so a phase header cannot select another arm. Item
    /// counts are bounded before any SQL read.
    ///
    /// # Errors
    /// Returns an error for another method, path, authority or phase, or an
    /// empty or oversized item list.
    pub fn validate_transport(
        &self,
        method: &str,
        path: &str,
        authority: &str,
        phase: &str,
    ) -> Result<()> {
        validate_inline_context(&self.context)?;
        ensure!(
            self.context.public_method == method
                && self.context.public_path == path
                && self.context.public_authority == authority
                && self.request.phase() == phase,
            "inline transport phase mismatch"
        );
        let items = match &self.request {
            DirectInlineLogicalRequest::Authorize { intents } => {
                (1..=MAX_DIRECT_INLINE_ITEMS).contains(&intents.len())
            }
            DirectInlineLogicalRequest::Commit { receipts } => {
                (1..=MAX_DIRECT_INLINE_ITEMS * MAX_DIRECT_PLACEMENTS).contains(&receipts.len())
            }
        };
        ensure!(items, "inline item count outside bounds");
        Ok(())
    }
}

impl DirectInlineCondition {
    /// Checks the condition's closed shape.
    ///
    /// # Errors
    /// Returns an error for a malformed ETag.
    pub fn validate(&self) -> Result<()> {
        if let Self::Match { etag } = self {
            ensure!(valid_direct_etag(etag), "invalid inline destination condition");
        }
        Ok(())
    }
}

impl DirectInlinePermission {
    /// Checks structure, audience and expiry against `latest_now`.
    ///
    /// # Errors
    /// Returns an error for malformed identity, another audience or expiry.
    pub fn validate(&self, deployment: &str, latest_now: u64) -> Result<()> {
        self.session.validate()?;
        self.condition.validate()?;
        ensure!(
            self.deployment_id == deployment
                && valid_direct_digest(&self.client_operation_id)
                && valid_direct_digest(&self.admission_digest)
                && self.placement_id.get() > 0
                && latest_now < self.expires_at.get(),
            "invalid or expired inline permission"
        );
        Ok(())
    }

    /// Checks that this permission authorizes `placement_id` of `admission`.
    ///
    /// # Errors
    /// Returns an error when the session, operation, admission or placement differ.
    pub fn validate_for(&self, admission: &DirectUploadAdmission) -> Result<()> {
        ensure!(
            self.session.session_id == admission.session_id
                && self.session.logical_fingerprint == admission.logical_fingerprint
                && self.client_operation_id == admission.intent.client_operation_id
                && self.admission_digest == direct_inline_admission_digest(admission)?
                && admission
                    .placements
                    .iter()
                    .any(|placement| placement.placement_id == self.placement_id),
            "inline permission differs from its admission"
        );
        Ok(())
    }

    /// Signs this permission with the storage-work key.
    ///
    /// # Errors
    /// Returns an error when encoding or signing fails.
    pub fn sign(self, key: &StorageWorkKey) -> Result<DirectSignedInlinePermission> {
        let signature = sign_value(key, PERMISSION_DOMAIN, &self)?;
        Ok(DirectSignedInlinePermission {
            permission: self,
            signature,
        })
    }
}

impl DirectSignedInlinePermission {
    /// Authenticates the permission and checks audience and expiry.
    ///
    /// # Errors
    /// Returns an error for another key or domain, a malformed or expired permission.
    pub fn verify(
        &self,
        key: &StorageWorkKey,
        deployment: &str,
        latest_now: u64,
    ) -> Result<&DirectInlinePermission> {
        verify_value(key, PERMISSION_DOMAIN, &self.permission, &self.signature)?;
        self.permission.validate(deployment, latest_now)?;
        Ok(&self.permission)
    }

    /// Returns the digest a receipt uses to name this exact signed permission.
    ///
    /// # Errors
    /// Returns an error when the permission cannot be encoded.
    pub fn digest(&self) -> Result<String> {
        domain_digest(PERMISSION_DOMAIN, self)
    }
}

impl DirectInlineReceipt {
    /// Checks the receipt against the original's admission and declaration.
    ///
    /// # Errors
    /// Returns an error for another audience, original, placement, digest or
    /// length, or a malformed ETag or version.
    pub fn validate_for(&self, admission: &DirectUploadAdmission, deployment: &str) -> Result<()> {
        ensure!(
            self.deployment_id == deployment
                && self.session.session_id == admission.session_id
                && self.session.logical_fingerprint == admission.logical_fingerprint
                && self.admission_digest == direct_inline_admission_digest(admission)?
                && admission
                    .placements
                    .iter()
                    .any(|placement| placement.placement_id == self.placement_id)
                && self.operation_id
                    == direct_inline_operation_id(&self.session, self.placement_id)?
                && valid_direct_digest(&self.permission_digest)
                && self.sha256 == admission.intent.expected_sha256
                && self.byte_size == admission.intent.byte_size
                && valid_direct_etag(&self.final_etag)
                && self
                    .provider_version
                    .as_ref()
                    .is_none_or(|version| !version.is_empty() && version.len() <= 512),
            "inline receipt differs from its original"
        );
        Ok(())
    }

    /// Signs this receipt with the physical guard key.
    ///
    /// # Errors
    /// Returns an error when encoding or signing fails.
    pub fn sign(self, key: &StorageWorkKey) -> Result<DirectSignedInlineReceipt> {
        let signature = sign_value(key, RECEIPT_DOMAIN, &self)?;
        Ok(DirectSignedInlineReceipt {
            receipt: self,
            signature,
        })
    }
}

impl DirectSignedInlineReceipt {
    /// Authenticates a receipt signed by the physical guard key.
    ///
    /// Signature validity proves guard provenance only; callers must still
    /// check [`DirectInlineReceipt::validate_for`] against the retained original.
    ///
    /// # Errors
    /// Returns an error for another key or domain.
    pub fn verify(&self, guard_key: &StorageWorkKey) -> Result<&DirectInlineReceipt> {
        verify_value(guard_key, RECEIPT_DOMAIN, &self.receipt, &self.signature)?;
        Ok(&self.receipt)
    }
}

/// Returns the digest that binds permissions and receipts to one admission.
///
/// # Errors
/// Returns an error when the admission cannot be encoded.
pub fn direct_inline_admission_digest(admission: &DirectUploadAdmission) -> Result<String> {
    domain_digest(ADMISSION_DOMAIN, admission)
}

/// Returns the stable guard effect operation of one original and placement.
///
/// A replay of the same original selects the same operation, so the guard
/// returns its retained receipt or resolves its pending attempt.
///
/// # Errors
/// Returns an error for a malformed session.
pub fn direct_inline_operation_id(
    session: &DirectSessionRef,
    placement_id: WireInteger,
) -> Result<String> {
    session.validate()?;
    let mut hash = Sha256::new();
    hash.update(OPERATION_DOMAIN);
    for field in [
        session.session_id.as_bytes(),
        session.logical_fingerprint.as_bytes(),
        placement_id.get().to_string().as_bytes(),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    Ok(hex::encode(hash.finalize()))
}

/// Signs an inline request envelope with the storage-work key.
///
/// # Errors
/// Returns an error for a malformed context, an oversized body or signing failure.
pub fn sign_direct_inline_request(
    key: &StorageWorkKey,
    envelope: &DirectInlineRequestEnvelope,
) -> Result<SignedDirectControl> {
    validate_inline_context(&envelope.context)?;
    sign_envelope(key, REQUEST_DOMAIN, envelope)
}

/// Authenticates an inline request envelope before any SQL or provider effect.
///
/// # Errors
/// Returns an error for a bad signature, noncanonical or oversized body, or an
/// invalid, foreign or expired context.
pub fn verify_direct_inline_request(
    key: &StorageWorkKey,
    signature: &str,
    body: &[u8],
    deployment: &str,
    executor_origin: &str,
    latest_now: u64,
) -> Result<DirectInlineRequestEnvelope> {
    let envelope: DirectInlineRequestEnvelope = verify_envelope(key, REQUEST_DOMAIN, signature, body)?;
    validate_inline_context(&envelope.context)?;
    envelope
        .context
        .validate(deployment, executor_origin, latest_now)?;
    Ok(envelope)
}

/// Signs an inline reply with the storage-work key.
///
/// # Errors
/// Returns an error for a malformed context, an oversized body or signing failure.
pub fn sign_direct_inline_reply(
    key: &StorageWorkKey,
    envelope: &DirectInlineReplyEnvelope,
) -> Result<SignedDirectControl> {
    validate_inline_context(&envelope.context)?;
    sign_envelope(key, REPLY_DOMAIN, envelope)
}

/// Authenticates an inline reply and correlates it with the exact request context.
///
/// # Errors
/// Returns an error for a bad signature, noncanonical or oversized body, or a
/// reply whose context differs from `expected`.
pub fn verify_direct_inline_reply(
    key: &StorageWorkKey,
    signature: &str,
    body: &[u8],
    expected: &DirectRequestContext,
) -> Result<DirectInlineReplyEnvelope> {
    let envelope: DirectInlineReplyEnvelope = verify_envelope(key, REPLY_DOMAIN, signature, body)?;
    ensure!(
        &envelope.context == expected,
        "inline reply correlation mismatch"
    );
    Ok(envelope)
}

fn validate_inline_context(context: &DirectRequestContext) -> Result<()> {
    ensure!(
        context.public_path == DIRECT_INLINE_PUBLIC_PATH,
        "inline control public path differs"
    );
    Ok(())
}

fn envelope_commitment(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut commitment = domain.to_vec();
    commitment.extend_from_slice(&Sha256::digest(body));
    commitment
}

fn sign_envelope<T: Serialize>(
    key: &StorageWorkKey,
    domain: &[u8],
    value: &T,
) -> Result<SignedDirectControl> {
    let body = encode_direct_inline_control(value)?;
    let signature = key
        .sign_body(&envelope_commitment(domain, &body))
        .map_err(|_| anyhow::anyhow!("inline control signing failed"))?;
    Ok(SignedDirectControl { body, signature })
}

fn verify_envelope<T: serde::de::DeserializeOwned + Serialize>(
    key: &StorageWorkKey,
    domain: &[u8],
    signature: &str,
    body: &[u8],
) -> Result<T> {
    ensure!(
        body.len() <= MAX_DIRECT_INLINE_CONTROL_BYTES,
        "inline control exceeds limit"
    );
    key.verify_body(signature, &envelope_commitment(domain, body))
        .map_err(|_| anyhow::anyhow!("inline control authentication failed"))?;
    let value: T = decode_direct_inline_control(body)?;
    ensure!(
        encode_direct_inline_control(&value)? == body,
        "noncanonical inline control"
    );
    Ok(value)
}

fn sign_value<T: Serialize>(key: &StorageWorkKey, domain: &[u8], value: &T) -> Result<String> {
    let body = serde_json::to_vec(value)?;
    key.sign_body(&[domain, &body].concat())
        .map_err(|_| anyhow::anyhow!("inline signing failed"))
}

fn verify_value<T: Serialize>(
    key: &StorageWorkKey,
    domain: &[u8],
    value: &T,
    signature: &str,
) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    key.verify_body(signature, &[domain, &body].concat())
        .map_err(|_| anyhow::anyhow!("inline authentication failed"))
}

fn domain_digest<T: Serialize>(domain: &[u8], value: &T) -> Result<String> {
    let body = serde_json::to_vec(value).context("inline digest encoding failed")?;
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(&body);
    Ok(hex::encode(hash.finalize()))
}

#[cfg(test)]
mod tests;
