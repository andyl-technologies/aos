//! Conditional single-request writes of inline pointers to external final keys.
//!
//! An inline Visibility pointer is published with one PUT whose destination
//! condition and SHA-256 checksum are signed headers, so the provider refuses
//! both a changed destination and a different body. The physical guard holds
//! the key's gate for the whole write.
//!
//! ```text
//! lease (write cohort, Put) -> slot -> Begin (inline journal) -> floor -> PUT
//! PUT  If-None-Match: * | If-Match: "<etag>", x-amz-checksum-sha256: <base64>
//! HEAD x-amz-checksum-mode: ENABLED        (only to resolve a refused repeat)
//! ```
//!
//! Responses are classified without exposing provider text:
//!
//! | Response                                   | Classification       |
//! |--------------------------------------------|----------------------|
//! | 2xx, strong ETag, matching or no checksum  | applied              |
//! | 412 Precondition Failed                    | precondition failed  |
//! | 2xx without a strong ETag or with another checksum | unknown      |
//! | 409 ConditionalRequestConflict, any other status, transport | unknown |
//!
//! Whether a precondition failure settles the record is decided by the
//! provider-neutral inline journal: only a first dispatch may settle it.
//!
//! Only a domain whose reviewed provider contract sets
//! `conditional_put_enforced` writes inline. S3-compatible providers that
//! ignore `If-Match` or `If-None-Match` on PUT would apply an unconditional
//! replacement, so an unqualified domain sends the item to the staged
//! lifecycle before any durable record or provider request.
//!
//! The pure condition, checksum and classification helpers live here and are
//! unit tested; `runtime` owns the lease, guard record and Fetch.

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_authority::control::StorageAuthorityObjectScope;
use aos_hub_db::storage_authority::external_object::copy::source::CopySourceClosure;
use aos_hub_db::storage_authority::lease::LeaseInteger;
use aos_hub_db::storage_authority::{GuardIncarnation, StorageGuardStamp};
use aos_hub_service::sigv4::DirectWriteCondition;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::direct_guard::inline::journal::{Observed, Written};
use crate::external_object::protocol::digest;
use crate::external_object::state::{Head, VisibleKind, VisibleReceipt};

#[cfg(target_arch = "wasm32")]
mod runtime;
#[cfg(target_arch = "wasm32")]
pub(crate) use runtime::{InlineWrite, PreparedInlineWrite};

#[cfg(test)]
mod tests;

/// Maximum provider version identifier a receipt may carry.
const MAX_PROVIDER_VERSION_BYTES: usize = 512;

/// Selects the signed destination condition for Native's recorded identity.
pub(crate) fn write_condition(condition: &DirectInlineCondition) -> DirectWriteCondition<'_> {
    match condition {
        DirectInlineCondition::Absent {} => DirectWriteCondition::Absent,
        DirectInlineCondition::Match { etag } => DirectWriteCondition::Match(etag),
    }
}

/// Encodes a declared lowercase hexadecimal SHA-256 as the S3 checksum header.
///
/// # Errors
/// Returns an error unless `sha256` is exactly 32 bytes of hexadecimal.
pub(crate) fn checksum_header(sha256: &str) -> Result<String> {
    let digest = hex::decode(sha256)?;
    ensure!(
        digest.len() == 32 && hex::encode(&digest) == sha256,
        "direct inline checksum declaration invalid"
    );
    Ok(base64::engine::general_purpose::STANDARD.encode(digest))
}

/// Response fields of one conditional PUT or checksum HEAD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Response<'a> {
    /// HTTP status code.
    pub(crate) status: u16,
    /// Raw `ETag` header.
    pub(crate) etag: Option<&'a str>,
    /// Raw `x-amz-version-id` header.
    pub(crate) version: Option<&'a str>,
    /// Raw `x-amz-checksum-sha256` header.
    pub(crate) checksum: Option<&'a str>,
    /// Raw `content-length` header.
    pub(crate) length: Option<&'a str>,
}

/// Classifies the provider response of one dispatched conditional PUT.
///
/// `expected_checksum` is the signed base64 checksum. A positive response
/// that echoes another checksum, or lacks a strong ETag, is not an
/// acknowledgement of this write.
pub(crate) fn classify_put(response: &Response<'_>, expected_checksum: &str) -> Written {
    if response.status == 412 {
        return Written::PreconditionFailed;
    }
    if !(200..300).contains(&response.status)
        || response
            .checksum
            .is_some_and(|checksum| checksum.trim() != expected_checksum)
    {
        return Written::Unknown;
    }
    let (Some(final_etag), Ok(provider_version)) =
        (strong_etag(response.etag), version(response.version))
    else {
        return Written::Unknown;
    };
    Written::Applied {
        final_etag,
        provider_version,
    }
}

/// Reads the destination identity from one checksum-mode HEAD.
///
/// A missing object is `None`. The checksum is reported only when the
/// provider retained a full-object SHA-256; a composite multipart checksum
/// or none at all leaves it absent, so the write stays unknown.
///
/// # Errors
/// Returns an error for any other status or a malformed identity.
pub(crate) fn observe_head(response: &Response<'_>) -> Result<Option<Observed>> {
    if response.status == 404 {
        return Ok(None);
    }
    ensure!(
        response.status == 200,
        "external inline checksum read not acknowledged"
    );
    let etag = strong_etag(response.etag)
        .ok_or_else(|| anyhow::anyhow!("external inline checksum read ETag invalid"))?;
    let byte_size: u64 = response
        .length
        .ok_or_else(|| anyhow::anyhow!("external inline checksum read length absent"))?
        .trim()
        .parse()?;
    let sha256 = response.checksum.and_then(|checksum| {
        base64::engine::general_purpose::STANDARD
            .decode(checksum.trim())
            .ok()
            .filter(|digest| digest.len() == 32)
            .map(hex::encode)
    });
    Ok(Some(Observed {
        etag,
        provider_version: version(response.version)?,
        sha256,
        byte_size,
    }))
}

fn strong_etag(raw: Option<&str>) -> Option<String> {
    let etag = aos_hub_model::delivery_http::strong_if_match_etag(raw?).ok()?;
    valid_direct_etag(&etag).then_some(etag)
}

/// Normalizes `x-amz-version-id`; `null` names an unversioned bucket.
fn version(raw: Option<&str>) -> Result<Option<String>> {
    let Some(value) = raw
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != "null")
    else {
        return Ok(None);
    };
    ensure!(
        value.len() <= MAX_PROVIDER_VERSION_BYTES && !value.chars().any(char::is_control),
        "external inline provider version invalid"
    );
    Ok(Some(value.to_owned()))
}

/// Immutable positive closure proof recorded when an inline Direct write applies.
///
/// Stored under [`inline_visible_receipt_key`] inside the final key's
/// `ExternalObjectGuard` Durable Object so protected inspection and copy
/// sources can positively verify inline-written objects on versionless buckets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::external_object) struct InlineVisibleReceipt {
    /// Record format version.
    pub(in crate::external_object) version: u32,
    /// Stable inline operation identifier (`direct_inline_operation_id`).
    pub(in crate::external_object) operation_id: String,
    /// Exact physical key scope guarded by this Durable Object.
    pub(in crate::external_object) scope: StorageAuthorityObjectScope,
    /// Digest of the inline effect intent (`InlineEffect::intent_digest`).
    pub(in crate::external_object) context_digest: String,
    /// Guard incarnation produced by this applied inline write.
    pub(in crate::external_object) incarnation: WireInteger,
    /// Exact declared and provider-verified lowercase hex SHA-256.
    pub(in crate::external_object) sha256: String,
    /// Exact declared object byte length.
    pub(in crate::external_object) byte_size: WireInteger,
    /// Exact strong quoted provider ETag acknowledged by the PUT/HEAD.
    pub(in crate::external_object) etag: String,
}

/// Returns the Durable Object KV storage key for one inline visible receipt.
pub(in crate::external_object) fn inline_visible_receipt_key(operation_id: &str) -> String {
    format!("external-object/inline-visible-receipt/v1/{operation_id}")
}

impl InlineVisibleReceipt {
    /// Validates that this receipt matches the guard head's current visible pointer.
    ///
    /// # Errors
    /// Returns an error for any version, kind, digest, scope, incarnation, or
    /// ETag/checksum mismatch.
    pub(in crate::external_object) fn validate(
        &self,
        head: &Head,
        visible: &VisibleReceipt,
    ) -> Result<()> {
        visible.validate(head)?;
        let normalized_etag = aos_hub_model::delivery_http::strong_if_match_etag(&self.etag)?;
        ensure!(
            self.version == 1
                && visible.kind == VisibleKind::InlineDirect
                && self.operation_id == visible.operation_id
                && self.scope == head.scope
                && self.context_digest == visible.context_digest
                && self.incarnation == head.incarnation
                && digest(self)? == visible.receipt_digest
                && valid_direct_digest(&self.sha256)
                && valid_direct_etag(&self.etag)
                && normalized_etag == self.etag
                && i64::try_from(self.byte_size.get()).is_ok(),
            "inline publication receipt differs"
        );
        Ok(())
    }

    /// Projects this validated inline receipt into a protected [`CopySourceClosure`].
    ///
    /// # Errors
    /// Returns an error if the receipt fails validation or overflows bounds.
    pub(in crate::external_object) fn to_closure(
        &self,
        head: &Head,
        visible: &VisibleReceipt,
    ) -> Result<CopySourceClosure> {
        self.validate(head, visible)?;
        let closure = CopySourceClosure {
            guard_stamp: StorageGuardStamp {
                physical_authority_id: head.scope.physical_authority_id.clone(),
                incarnation: GuardIncarnation::parse(head.incarnation.get().to_string())?,
            },
            receipt_digest: visible.receipt_digest.clone(),
            sha256: self.sha256.clone(),
            bytes: LeaseInteger::new(i64::try_from(self.byte_size.get())?)?,
            etag: Some(self.etag.clone()),
        };
        closure.validate()?;
        Ok(closure)
    }
}

/// Loads one immutable inline visible receipt from Durable Object storage.
///
/// # Errors
/// Returns an error for a storage failure or malformed JSON.
#[cfg(target_arch = "wasm32")]
pub(in crate::external_object) async fn load_inline_visible_receipt(
    storage: &worker::Storage,
    operation_id: &str,
) -> Result<Option<InlineVisibleReceipt>> {
    let raw = storage
        .get::<String>(&inline_visible_receipt_key(operation_id))
        .await?;
    crate::external_object::storage::decode(raw, 16 * 1024)
}
