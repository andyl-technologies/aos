//! Server-side managed R2 multipart copy planning, signing, and wave control.
//!
//! Non-empty managed R2 promotions copy directly inside R2 using S3
//! `UploadPartCopy` over uniform 64 MiB byte ranges so payload bytes never pass
//! through the Worker WASM isolate. R2 requires every multipart part except
//! the final part to have an identical byte length (`>= MIN_DIRECT_PART_BYTES`).
//!
//! ```xml
//! <CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;etag-1&quot;</ETag></Part></CompleteMultipartUpload>
//! ```
//!
//! Source immutability is enforced by checking that R2 `HEAD` on the private
//! staging key matches the exact verified `closed` incarnation (`version`,
//! `etag`, `byte_size`) both before copying and again before
//! `CompleteMultipartUpload`.

use std::future::Future;

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::{
    DirectChecksumAlgorithm, DirectHostedSdkObjectReceipt, MAX_DIRECT_GRANT_URL_BYTES,
    MAX_DIRECT_OBJECT_BYTES, MAX_DIRECT_PART_BYTES, MAX_DIRECT_PARTS, MIN_DIRECT_PART_BYTES,
    WireInteger, valid_direct_etag,
};
use aos_hub_service::s3surface::MAX_DIRECT_COMPLETE_XML_BYTES;
use aos_hub_service::sigv4::{
    DirectPartCopySource, DirectSignedProviderRequest, PresignParams, amz_date_from_unix,
    presign_direct_create_multipart, presign_direct_upload_part_copy, presign_multipart_url,
};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

/// Uniform target part size for server-side R2 `UploadPartCopy` (64 MiB).
///
/// Using the maximum direct part size satisfies R2's uniform non-final part
/// size requirement while minimizing subrequests (10 parts for 634.8 MiB,
/// 80 parts for 5 GiB).
pub(crate) const SERVER_COPY_PART_BYTES: u64 = MAX_DIRECT_PART_BYTES;

/// Bounded per-wave parallelism for server-side R2 `UploadPartCopy` dispatches.
pub(crate) const SERVER_COPY_CONCURRENCY: usize = 8;

/// Presign validity window (seconds) for server-owned managed R2 S3 requests.
pub(crate) const SERVER_COPY_SIGN_TTL_SECS: u32 = 60;

/// Maximum presign validity ceiling (seconds) enforced by the direct signer.
pub(crate) const MAX_SERVER_COPY_SIGN_TTL_SECS: u32 = 300;

/// One exact inclusive byte range copied from the closed staging object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopyPartSpec {
    /// One-based destination multipart part number (`1..=MAX_DIRECT_PARTS`).
    pub(crate) part_number: u32,
    /// Inclusive starting byte offset in the staging object.
    pub(crate) first_byte: u64,
    /// Inclusive ending byte offset in the staging object.
    pub(crate) last_byte: u64,
}

impl CopyPartSpec {
    /// Returns the exact non-zero byte length covered by this copy range.
    ///
    /// # Errors
    /// Returns an error if the range is inverted, out of object bounds, or
    /// exceeds [`MAX_DIRECT_PART_BYTES`].
    pub(crate) fn byte_size(&self) -> Result<u64> {
        ensure!(
            (1..=MAX_DIRECT_PARTS).contains(&self.part_number)
                && self.first_byte <= self.last_byte
                && self.last_byte < MAX_DIRECT_OBJECT_BYTES,
            "invalid managed server copy range"
        );
        let length = self
            .last_byte
            .checked_sub(self.first_byte)
            .and_then(|span| span.checked_add(1))
            .ok_or_else(|| anyhow::anyhow!("managed server copy range overflow"))?;
        ensure!(
            length > 0 && length <= MAX_DIRECT_PART_BYTES,
            "invalid managed server copy part length"
        );
        Ok(length)
    }
}

/// Positive server-side `UploadPartCopy` receipt for one exact [`CopyPartSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopiedPartReceipt {
    /// Exact copy range dispatched to R2.
    pub(crate) spec: CopyPartSpec,
    /// Canonical strong quoted ETag returned in `<CopyPartResult>`.
    pub(crate) etag: String,
}

/// Managed Cloudflare R2 S3 endpoint coordinates and Worker-owned credentials.
///
/// Debug formatting redacts credentials and coordinates so secrets never appear
/// in logs or error diagnostics.
#[derive(Clone)]
pub(crate) struct ManagedS3Endpoint<'a> {
    /// Cloudflare 32-character lowercase hexadecimal account identifier.
    pub(crate) account_id: &'a str,
    /// Admitted managed R2 bucket name.
    pub(crate) bucket_name: &'a str,
    /// Worker-owned R2 S3 access key identifier.
    pub(crate) access_key: &'a str,
    /// Worker-owned R2 S3 secret access key.
    pub(crate) secret_key: &'a str,
    /// Optional SigV4 `Host` authority override (`host` or `host:port`).
    pub(crate) s3_host_override: Option<&'a str>,
}

impl std::fmt::Debug for ManagedS3Endpoint<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagedS3Endpoint")
            .field("endpoint", &"[REDACTED]")
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

/// Partitions a non-empty object into uniform R2-valid `UploadPartCopy` ranges.
///
/// Every part except the final part has exact byte length `copy_part_size`;
/// the final part has length `1..=copy_part_size`. Single-part objects smaller
/// than [`MIN_DIRECT_PART_BYTES`] produce one part covering `0..=(total - 1)`.
///
/// # Errors
/// Returns an error if `total_bytes` is zero or exceeds
/// [`MAX_DIRECT_OBJECT_BYTES`], if `copy_part_size` falls outside
/// `MIN_DIRECT_PART_BYTES..=MAX_DIRECT_PART_BYTES`, or if the resulting part
/// count exceeds [`MAX_DIRECT_PARTS`].
pub(crate) fn plan_copy_parts(total_bytes: u64, copy_part_size: u64) -> Result<Vec<CopyPartSpec>> {
    ensure!(
        total_bytes > 0 && total_bytes <= MAX_DIRECT_OBJECT_BYTES,
        "managed server copy requires a bounded non-empty object"
    );
    ensure!(
        (MIN_DIRECT_PART_BYTES..=MAX_DIRECT_PART_BYTES).contains(&copy_part_size),
        "managed server copy part size out of bounds"
    );

    let part_count = total_bytes.div_ceil(copy_part_size);
    ensure!(
        (1..=u64::from(MAX_DIRECT_PARTS)).contains(&part_count),
        "managed server copy part count exceeds limit"
    );

    let count = usize::try_from(part_count)
        .map_err(|_| anyhow::anyhow!("managed server copy part count overflow"))?;
    let mut specs = Vec::with_capacity(count);
    for index in 0..part_count {
        let part_number = u32::try_from(index + 1)
            .map_err(|_| anyhow::anyhow!("managed server copy part number overflow"))?;
        let first_byte = index
            .checked_mul(copy_part_size)
            .ok_or_else(|| anyhow::anyhow!("managed server copy offset overflow"))?;
        let length = (total_bytes - first_byte).min(copy_part_size);
        let last_byte = first_byte
            .checked_add(length)
            .and_then(|end| end.checked_sub(1))
            .ok_or_else(|| anyhow::anyhow!("managed server copy end offset overflow"))?;
        specs.push(CopyPartSpec {
            part_number,
            first_byte,
            last_byte,
        });
    }
    Ok(specs)
}

/// Validates that `copied` exactly covers `total_bytes` in `expected` order.
///
/// # Errors
/// Returns an error for missing/extra parts, reordered or non-contiguous byte
/// ranges, non-uniform non-final part sizes, mismatched specs, or invalid ETags.
pub(crate) fn validate_copied_parts(
    total_bytes: u64,
    expected: &[CopyPartSpec],
    copied: &[CopiedPartReceipt],
) -> Result<()> {
    ensure!(
        total_bytes > 0 && total_bytes <= MAX_DIRECT_OBJECT_BYTES,
        "managed server copy total size invalid"
    );
    ensure!(
        !expected.is_empty()
            && expected.len() == copied.len()
            && copied.len() <= MAX_DIRECT_PARTS as usize,
        "managed server copy part count mismatch"
    );

    let mut offset = 0_u64;
    let mut uniform_size: Option<u64> = None;
    let last_index = expected.len() - 1;
    for (index, (spec, receipt)) in expected.iter().zip(copied).enumerate() {
        ensure!(
            receipt.spec == *spec
                && spec.part_number as usize == index + 1
                && spec.first_byte == offset
                && valid_direct_etag(&receipt.etag),
            "managed server copy receipt geometry differs"
        );
        let length = spec.byte_size()?;
        if index < last_index {
            ensure!(
                length >= MIN_DIRECT_PART_BYTES,
                "managed server copy non-final part below minimum"
            );
            match uniform_size {
                Some(expected_len) => ensure!(
                    length == expected_len,
                    "managed server copy non-final part sizes not uniform"
                ),
                None => uniform_size = Some(length),
            }
        } else if let Some(expected_len) = uniform_size {
            ensure!(
                length <= expected_len,
                "managed server copy final part exceeds uniform part size"
            );
        }
        offset = offset
            .checked_add(length)
            .ok_or_else(|| anyhow::anyhow!("managed server copy total overflow"))?;
    }
    ensure!(
        offset == total_bytes,
        "managed server copy total bytes mismatch"
    );
    Ok(())
}

/// Encodes the ordered `<CompleteMultipartUpload>` XML body for server copies.
///
/// # Errors
/// Returns an error if the copied part receipts fail [`validate_copied_parts`]
/// or if the resulting XML exceeds [`MAX_DIRECT_COMPLETE_XML_BYTES`].
pub(crate) fn complete_copy_multipart_xml(
    total_bytes: u64,
    expected: &[CopyPartSpec],
    copied: &[CopiedPartReceipt],
) -> Result<String> {
    validate_copied_parts(total_bytes, expected, copied)?;
    let mut xml = String::from("<CompleteMultipartUpload>");
    for receipt in copied {
        let etag = receipt.etag.replace('"', "&quot;");
        let part = format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{etag}</ETag></Part>",
            receipt.spec.part_number
        );
        ensure!(
            xml.len()
                .checked_add(part.len())
                .and_then(|n| n.checked_add("</CompleteMultipartUpload>".len()))
                .is_some_and(|n| n <= MAX_DIRECT_COMPLETE_XML_BYTES),
            "managed server copy complete XML exceeds limit"
        );
        xml.push_str(&part);
    }
    xml.push_str("</CompleteMultipartUpload>");
    Ok(xml)
}

/// Signs server-owned `CreateMultipartUpload` (`POST ?uploads`) against R2.
///
/// # Errors
/// Returns an error for invalid endpoint coordinates, unsafe destination key,
/// or SigV4 signing failure.
pub(crate) fn sign_create_multipart(
    endpoint: &ManagedS3Endpoint<'_>,
    destination_key: &str,
    now: i64,
) -> Result<DirectSignedProviderRequest> {
    with_presign_params(endpoint, destination_key, now, |params| {
        presign_direct_create_multipart(
            params,
            DirectChecksumAlgorithm::Sha256,
            MAX_SERVER_COPY_SIGN_TTL_SECS,
        )
    })
}

/// Signs one server-owned `UploadPartCopy` (`PUT ?partNumber=N&uploadId=ID`).
///
/// # Errors
/// Returns an error for invalid endpoint coordinates, malformed source or
/// destination keys, invalid range geometry, or SigV4 signing failure.
pub(crate) fn sign_upload_part_copy(
    endpoint: &ManagedS3Endpoint<'_>,
    source_key: &str,
    destination_key: &str,
    upload_id: &str,
    spec: &CopyPartSpec,
    now: i64,
) -> Result<DirectSignedProviderRequest> {
    spec.byte_size()?;
    with_presign_params(endpoint, destination_key, now, |params| {
        presign_direct_upload_part_copy(
            params,
            upload_id,
            spec.part_number,
            &DirectPartCopySource {
                bucket: endpoint.bucket_name,
                full_key: source_key,
                first_byte: spec.first_byte,
                last_byte: spec.last_byte,
            },
            MAX_SERVER_COPY_SIGN_TTL_SECS,
        )
    })
}

/// Signs server-owned `CompleteMultipartUpload` (`POST ?uploadId=ID`).
///
/// # Errors
/// Returns an error for invalid endpoint coordinates, invalid `upload_id`,
/// excessive presigned URL length, or SigV4 signing failure.
pub(crate) fn sign_complete_multipart(
    endpoint: &ManagedS3Endpoint<'_>,
    destination_key: &str,
    upload_id: &str,
    now: i64,
) -> Result<DirectSignedProviderRequest> {
    ensure!(
        !upload_id.is_empty()
            && upload_id.len() <= 2048
            && !upload_id.chars().any(char::is_control),
        "invalid managed server copy upload identity"
    );
    with_presign_params(endpoint, destination_key, now, |params| {
        let url = presign_multipart_url(params, "POST", &[("uploadId", upload_id.to_owned())])
            .map_err(|_| anyhow::anyhow!("direct provider signing failed"))?;
        ensure!(
            url.len() <= MAX_DIRECT_GRANT_URL_BYTES,
            "direct provider URL exceeds limit"
        );
        Ok(DirectSignedProviderRequest {
            url,
            required_headers: Vec::new(),
        })
    })
}

/// Verifies that an observed R2 `HEAD` matches the exact closed staging object.
///
/// Used before copying and again before `CompleteMultipartUpload` so any
/// out-of-band overwrite or deletion of the staging key fails closed without
/// re-streaming the full object through WASM.
///
/// # Errors
/// Returns an error when the staging object is absent or its `version`,
/// `etag`, or `byte_size` differs from `expected`.
pub(crate) fn verify_source_incarnation(
    observed: Option<&DirectHostedSdkObjectReceipt>,
    expected: &DirectHostedSdkObjectReceipt,
    expected_size: WireInteger,
) -> Result<()> {
    ensure!(
        expected.byte_size == expected_size && observed == Some(expected),
        "direct SDK source incarnation changed"
    );
    Ok(())
}

/// Verifies that the final R2 `HEAD` matches `CompleteMultipartUpload`'s ETag.
///
/// # Errors
/// Returns an error if the completed ETag is invalid, the destination `HEAD`
/// ETag or size differs, or the R2 provider version is malformed.
pub(crate) fn verify_final_receipt(
    head: &DirectHostedSdkObjectReceipt,
    completed_etag: &str,
    expected_size: WireInteger,
) -> Result<()> {
    ensure!(
        valid_direct_etag(completed_etag)
            && head.etag == completed_etag
            && head.byte_size == expected_size
            && aos_hub_db::storage_work::valid_provider_version(&head.version),
        "direct final positive acknowledgement differs"
    );
    Ok(())
}

/// Executes uncheckpointed copy parts in bounded parallel waves.
///
/// Already-present entries in `existing` are skipped without redispatching.
/// Each wave runs up to `concurrency` copies in parallel, drains all futures
/// in the wave, and checkpoints every successful receipt before returning any
/// wave failure. Later waves are never dispatched after a failure.
///
/// # Errors
/// Returns an error if `before_wave` refuses (e.g. expired permission), if any
/// copy or checkpoint fails, or if the assembled receipts fail
/// [`validate_copied_parts`].
pub(crate) async fn run_copy_waves<Before, CopyF, CopyFut, CheckF, CheckFut>(
    total_bytes: u64,
    specs: &[CopyPartSpec],
    mut existing: Vec<Option<CopiedPartReceipt>>,
    concurrency: usize,
    before_wave: Before,
    copy_one: CopyF,
    mut checkpoint: CheckF,
) -> Result<Vec<CopiedPartReceipt>>
where
    Before: Fn() -> Result<()>,
    CopyF: Fn(CopyPartSpec) -> CopyFut,
    CopyFut: Future<Output = Result<CopiedPartReceipt>>,
    CheckF: FnMut(CopiedPartReceipt) -> CheckFut,
    CheckFut: Future<Output = Result<()>>,
{
    ensure!(
        concurrency > 0 && existing.len() == specs.len(),
        "invalid managed server copy wave state"
    );

    let missing: Vec<usize> = existing
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| entry.is_none().then_some(index))
        .collect();

    for wave in missing.chunks(concurrency) {
        before_wave()?;
        let results = join_all(wave.iter().map(|&index| copy_one(specs[index]))).await;
        let mut first_error: Option<anyhow::Error> = None;

        for (&index, result) in wave.iter().zip(results) {
            match result {
                Ok(receipt) => {
                    let valid = receipt.spec == specs[index] && valid_direct_etag(&receipt.etag);
                    if !valid {
                        if first_error.is_none() {
                            first_error = Some(anyhow::anyhow!(
                                "direct final copy original descriptor differs"
                            ));
                        }
                        continue;
                    }
                    checkpoint(receipt.clone()).await?;
                    existing[index] = Some(receipt);
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }

        if let Some(error) = first_error {
            return Err(error);
        }
    }

    let copied = existing
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| anyhow::anyhow!("managed server copy incomplete"))?;
    validate_copied_parts(total_bytes, specs, &copied)?;
    Ok(copied)
}

fn with_presign_params<T>(
    endpoint: &ManagedS3Endpoint<'_>,
    destination_key: &str,
    now: i64,
    sign: impl FnOnce(&PresignParams<'_>) -> Result<T>,
) -> Result<T> {
    ensure!(
        now >= 0
            && endpoint.account_id.len() == 32
            && endpoint
                .account_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && !endpoint.bucket_name.is_empty()
            && !destination_key.is_empty()
            && !destination_key.starts_with('/'),
        "invalid managed server copy endpoint"
    );
    let host = match endpoint.s3_host_override {
        Some(override_host) => override_host.to_owned(),
        None => format!("{}.r2.cloudflarestorage.com", endpoint.account_id),
    };
    let path = format!("/{}/{}", endpoint.bucket_name, destination_key);
    let amz_date = amz_date_from_unix(now);
    sign(&PresignParams {
        access_key: endpoint.access_key,
        secret_key: endpoint.secret_key,
        region: "auto",
        service: "s3",
        scheme: "https",
        host: &host,
        path: &path,
        expires_secs: SERVER_COPY_SIGN_TTL_SECS,
        amz_date: &amz_date,
    })
}

#[cfg(test)]
mod tests;
