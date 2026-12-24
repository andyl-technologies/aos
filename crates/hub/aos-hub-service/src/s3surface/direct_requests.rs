//! Narrow direct multipart signing using the surface's private parsed credentials.

use anyhow::{Result, ensure};

use crate::sigv4::DirectPartCopySource;
use crate::sigv4::DirectSignedProviderRequest;
use crate::sigv4::DirectWriteCondition;
use crate::sigv4::PresignParams;
use aos_hub_db::direct_upload::DirectChecksumAlgorithm;
use aos_hub_db::direct_upload::DirectPart;

use super::S3Surface;

impl S3Surface {
    /// Signs a full read of the retained stage's strong ETag and actual optional version.
    ///
    /// # Errors
    /// Returns an error for unsafe or public coordinates, malformed closure
    /// metadata, expired credentials, excessive lifetime, or signing failure.
    pub fn closed_stage_read_request(
        &self,
        path: &str,
        etag: &str,
        provider_version: Option<&str>,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |parameters| {
            crate::sigv4::presign_closed_stage_read(parameters, etag, provider_version, maximum_ttl)
        })
    }

    /// Signs only an independently authorized conditional empty OCI PUT.
    ///
    /// # Errors
    /// Refuses public or unsafe coordinates, expiry and invalid signing inputs.
    pub fn external_oci_empty_put_request(
        &self,
        path: &str,
        now: i64,
    ) -> Result<DirectSignedProviderRequest> {
        self.external_oci_empty_put_request_with_attempt(path, None, now)
    }

    /// Signs a conditional empty PUT carrying an optional monotonic guard
    /// attempt stamp (`EFF-3`).
    ///
    /// # Errors
    /// Refuses zero attempt, public or unsafe coordinates, expiry, and invalid
    /// signing inputs.
    pub fn external_oci_empty_put_request_with_attempt(
        &self,
        path: &str,
        attempt: Option<u64>,
        now: i64,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, 30, |parameters| {
            crate::sigv4::presign_external_oci_empty_put_with_attempt(parameters, attempt, 30)
        })
    }

    /// Signs a standalone native conditional zero-byte PUT carrying an optional
    /// monotonic guard attempt stamp (`EFF-3`).
    ///
    /// # Errors
    /// Refuses zero attempt, weak ETag, public or unsafe coordinates, or
    /// signing failure.
    pub fn native_empty_put_request_with_attempt(
        &self,
        path: &str,
        prior_etag: Option<&str>,
        attempt: Option<u64>,
        now: i64,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, 30, |parameters| {
            crate::sigv4::presign_native_empty_put_with_attempt(parameters, prior_etag, attempt, 30)
        })
    }

    /// Signs transport for an independently authorized OCI conditional read.
    ///
    /// A real optional version and strong ETag are signed verbatim. Guard stamps
    /// and business permission are checked by the OCI executor, never inferred.
    ///
    /// # Errors
    /// Refuses invalid material, false version/tag, excessive range or lifetime.
    pub fn oci_conditional_read_request(
        &self,
        path: &str,
        head: bool,
        etag: &str,
        provider_version: Option<&str>,
        range: Option<(u64, u64)>,
        now: i64,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, 30, |parameters| {
            crate::sigv4::presign_oci_conditional_read(
                parameters,
                head,
                etag,
                provider_version,
                range,
                30,
            )
        })
    }

    /// Signs one bounded immutable source range with exact version and If-Match.
    ///
    /// # Errors
    /// Returns an error for invalid surface, source version/condition, range,
    /// current material lifetime or signing failure.
    pub fn versioned_conditional_range_request(
        &self,
        path: &str,
        source: &aos_hub_db::storage_authority::external_object::copy::CopySourceObject,
        offset: u64,
        bytes: u64,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |parameters| {
            crate::sigv4::presign_versioned_conditional_range(
                parameters,
                source,
                offset,
                bytes,
                maximum_ttl,
            )
        })
    }

    /// Signs metadata observation of one exact external provider version.
    ///
    /// # Errors
    /// Returns an error for an invalid path/version, expired material or signing failure.
    pub fn versioned_head_url(
        &self,
        path: &str,
        provider_version: &str,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<String> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_versioned_head(params, provider_version)
        })
    }

    /// Signs one conditional DELETE of the reviewed immutable provider version.
    ///
    /// # Errors
    /// Returns an error for unsafe coordinates, public access, invalid version,
    /// entity tag, clock, lifetime, or signing failure.
    pub fn versioned_conditional_delete_url(
        &self,
        path: &str,
        provider_version: &str,
        etag: &str,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<String> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_versioned_conditional_delete(params, provider_version, etag)
        })
    }

    /// Signs exact private-stage UploadPart with negotiated length/checksum.
    ///
    /// # Errors
    /// Returns a value-free error for unsafe coordinates, public surface,
    /// invalid clock/TTL, malformed part or signing failure.
    pub fn direct_upload_part_request(
        &self,
        path: &str,
        upload_id: &str,
        part: &DirectPart,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_direct_upload_part(params, upload_id, part, maximum_ttl)
        })
    }

    /// Signs server-only UploadPartCopy with exact source bucket/key/range.
    ///
    /// # Errors
    /// Returns a value-free error for invalid surface, source, destination,
    /// clock/TTL or signing. Source immutability must be proven by the caller.
    pub fn direct_upload_part_copy_request(
        &self,
        path: &str,
        upload_id: &str,
        part_number: u32,
        source: &DirectPartCopySource<'_>,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_direct_upload_part_copy(
                params,
                upload_id,
                part_number,
                source,
                maximum_ttl,
            )
        })
    }

    /// Signs a server-only exact private-stage ListParts page.
    ///
    /// # Errors
    /// Returns an error for invalid surface, page coordinates, clock/TTL or signing.
    pub fn direct_list_parts_request(
        &self,
        path: &str,
        upload_id: &str,
        after_part: u32,
        maximum_parts: u32,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_direct_list_parts(
                params,
                upload_id,
                after_part,
                maximum_parts,
                maximum_ttl,
            )
        })
    }

    /// Signs private-stage multipart upload creation (`POST ?uploads`).
    ///
    /// Per-part SHA-256 verification uses SigV4 `x-amz-content-sha256` on each
    /// `UploadPart` rather than S3 composite checksum negotiation headers.
    ///
    /// # Errors
    /// Returns an error for invalid surface, clock/TTL, or signing failure.
    pub fn direct_create_multipart_request(
        &self,
        path: &str,
        checksum: DirectChecksumAlgorithm,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.direct_create_multipart_request_with_attempt(path, checksum, None, now, maximum_ttl)
    }

    /// Signs multipart upload creation (`POST ?uploads`) with an optional
    /// monotonic guard attempt stamp (`EFF-3`).
    ///
    /// # Errors
    /// Returns an error for zero attempt, invalid surface, clock/TTL, or
    /// signing failure.
    pub fn direct_create_multipart_request_with_attempt(
        &self,
        path: &str,
        checksum: DirectChecksumAlgorithm,
        attempt: Option<u64>,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_direct_create_multipart_with_attempt(
                params,
                checksum,
                attempt,
                maximum_ttl,
            )
        })
    }

    /// Signs one whole-object PUT conditional on the destination's identity.
    ///
    /// The condition, length and provider-enforced SHA-256 checksum are signed
    /// headers; the caller authorizes the write independently.
    ///
    /// # Errors
    /// Returns an error for unsafe or public coordinates, expired credentials,
    /// a weak ETag, an oversized length, a non-canonical checksum, an excessive
    /// lifetime or a signing failure.
    pub fn direct_conditional_put_request(
        &self,
        path: &str,
        condition: DirectWriteCondition<'_>,
        byte_size: u64,
        sha256_base64: &str,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_direct_conditional_put(
                params,
                condition,
                byte_size,
                sha256_base64,
                maximum_ttl,
            )
        })
    }

    /// Signs one HEAD that returns the destination's retained checksums.
    ///
    /// # Errors
    /// Returns an error for unsafe or public coordinates, expired credentials,
    /// an excessive lifetime or a signing failure.
    pub fn direct_checksum_head_request(
        &self,
        path: &str,
        now: i64,
        maximum_ttl: u32,
    ) -> Result<DirectSignedProviderRequest> {
        self.with_direct_params(path, now, maximum_ttl, |params| {
            crate::sigv4::presign_direct_checksum_head(params, maximum_ttl)
        })
    }

    fn with_direct_params<T>(
        &self,
        path: &str,
        now: i64,
        maximum_ttl: u32,
        sign: impl FnOnce(&PresignParams<'_>) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            now >= 0 && (1..=604800).contains(&maximum_ttl),
            "invalid direct provider clock or lifetime"
        );
        aos_hub_model::url_guard::validate_http_surface_path(path)
            .map_err(|_| anyhow::anyhow!("invalid direct surface path"))?;
        let creds = self
            .creds
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("direct provider surface requires credentials"))?;
        let key = if self.key_prefix.is_empty() {
            path.to_owned()
        } else {
            format!("{}/{}", self.key_prefix.trim_end_matches('/'), path)
        };
        let object_path = format!("/{key}");
        let amz_date = crate::sigv4::amz_date_from_unix(now);
        sign(&PresignParams {
            access_key: &creds.access_key,
            secret_key: &creds.secret_key,
            region: &creds.region,
            service: "s3",
            scheme: &self.scheme,
            host: &self.host,
            path: &object_path,
            expires_secs: maximum_ttl,
            amz_date: &amz_date,
        })
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::s3surface::S3Creds;

    const CHECKSUM: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    fn surface() -> S3Surface {
        S3Surface {
            scheme: "https".into(),
            host: "objects.example".into(),
            key_prefix: "bucket/tenant".into(),
            creds: Some(S3Creds {
                region: "us-east-1".into(),
                access_key: Zeroizing::new("access".into()),
                secret_key: Zeroizing::new("secret".into()),
            }),
        }
    }

    #[test]
    fn conditional_put_signs_the_prefixed_final_key() {
        let signed = surface()
            .direct_conditional_put_request(
                "refs/heads/main",
                DirectWriteCondition::Match("\"etag\""),
                5,
                CHECKSUM,
                1_700_000_000,
                30,
            )
            .unwrap();

        assert!(
            signed
                .url
                .starts_with("https://objects.example/bucket/tenant/refs/heads/main?")
        );
        assert!(signed.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bhost%3Bif-match%3Bx-amz-checksum-sha256"
        ));
        assert_eq!(signed.required_headers.len(), 3);
    }

    #[test]
    fn checksum_head_signs_checksum_mode_on_the_final_key() {
        let signed = surface()
            .direct_checksum_head_request("refs/heads/main", 1_700_000_000, 30)
            .unwrap();

        assert!(
            signed
                .url
                .starts_with("https://objects.example/bucket/tenant/refs/heads/main?")
        );
        assert!(
            signed
                .url
                .contains("X-Amz-SignedHeaders=host%3Bx-amz-checksum-mode")
        );
    }

    #[test]
    fn conditional_requests_refuse_a_surface_without_credentials() {
        let public = S3Surface {
            creds: None,
            ..surface()
        };

        assert!(
            public
                .direct_conditional_put_request(
                    "refs/heads/main",
                    DirectWriteCondition::Absent,
                    1,
                    CHECKSUM,
                    1_700_000_000,
                    30,
                )
                .is_err()
        );
        assert!(
            public
                .direct_checksum_head_request("refs/heads/main", 1_700_000_000, 30)
                .is_err()
        );
    }
}
