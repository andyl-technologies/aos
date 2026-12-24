//! Signed single-request conditional writes and checksum reads of final keys.
//!
//! An inline pointer is published with one PUT whose destination condition
//! and provider-enforced SHA-256 checksum are signed headers, so a request
//! that drops or changes either one fails SigV4 verification at the provider.
//!
//! ```text
//! PUT  content-length, if-none-match: *  | if-match: "<etag>", x-amz-checksum-sha256
//! HEAD x-amz-checksum-mode: ENABLED
//! ```
//!
//! Like every query-authenticated request of this crate, the canonical
//! payload hash is `UNSIGNED-PAYLOAD`; for the single-request conditional
//! writes in this module, `x-amz-content-sha256` is neither sent nor signed.
//! Body integrity instead rests on the signed `x-amz-checksum-sha256`, which
//! the provider verifies against the received body before it applies the write.

use anyhow::{Result, ensure};
use base64::Engine as _;

use aos_hub_db::direct_upload::MAX_DIRECT_OBJECT_BYTES;
use aos_hub_db::direct_upload::valid_direct_etag;

use super::{DirectSignedProviderRequest, PresignParams, signed, validate};

/// Destination identity a conditional write requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectWriteCondition<'a> {
    /// The key must be absent (`If-None-Match: *`).
    Absent,
    /// The key must currently have this exact quoted strong ETag (`If-Match`).
    Match(&'a str),
}

/// Signs one whole-object PUT conditional on the destination's identity.
///
/// The signed header set is `content-length`, the condition header and
/// `x-amz-checksum-sha256`. The caller sends exactly these headers and the
/// body whose length and SHA-256 they declare.
///
/// # Errors
/// Returns a value-free error for invalid coordinates, a weak or malformed
/// ETag, an oversized length, a checksum that is not the standard base64 of
/// 32 bytes, an excessive lifetime or URL size, or a signing failure.
pub fn presign_direct_conditional_put(
    p: &PresignParams<'_>,
    condition: DirectWriteCondition<'_>,
    byte_size: u64,
    sha256_base64: &str,
    maximum_expires_secs: u32,
) -> Result<DirectSignedProviderRequest> {
    validate(p, None, maximum_expires_secs)?;
    ensure!(
        byte_size <= MAX_DIRECT_OBJECT_BYTES,
        "direct conditional write exceeds object bound"
    );
    // Only the canonical padded encoding of exactly 32 bytes is signed, so
    // a provider comparing checksum text sees the value the caller hashed.
    let engine = base64::engine::general_purpose::STANDARD;
    ensure!(
        engine
            .decode(sha256_base64)
            .is_ok_and(|digest| digest.len() == 32 && engine.encode(&digest) == sha256_base64),
        "invalid direct conditional write checksum"
    );
    let condition = match condition {
        DirectWriteCondition::Absent => ("if-none-match", "*".to_owned()),
        DirectWriteCondition::Match(etag) => {
            ensure!(
                valid_direct_etag(etag),
                "invalid direct conditional write ETag"
            );
            ("if-match", etag.to_owned())
        }
    };

    let headers = [
        ("content-length", byte_size.to_string()),
        condition,
        ("x-amz-checksum-sha256", sha256_base64.to_owned()),
    ];
    signed(p, "PUT", &[], &headers)
}

/// Signs one HEAD that asks the provider to return its stored checksums.
///
/// `x-amz-checksum-mode: ENABLED` is signed, so the provider reports the
/// full-object SHA-256 it retained for a checksummed write.
///
/// # Errors
/// Returns a value-free error for invalid coordinates, an excessive lifetime
/// or URL size, or a signing failure.
pub fn presign_direct_checksum_head(
    p: &PresignParams<'_>,
    maximum_expires_secs: u32,
) -> Result<DirectSignedProviderRequest> {
    validate(p, None, maximum_expires_secs)?;
    signed(
        p,
        "HEAD",
        &[],
        &[("x-amz-checksum-mode", "ENABLED".to_owned())],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> PresignParams<'static> {
        PresignParams {
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "s3",
            scheme: "https",
            host: "examplebucket.s3.amazonaws.com",
            path: "/bucket/refs/heads/main",
            expires_secs: 30,
            amz_date: "20130524T000000Z",
        }
    }

    const CHECKSUM: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    #[test]
    fn absent_write_signs_wildcard_condition_length_and_checksum() {
        let signed = presign_direct_conditional_put(
            &params(),
            DirectWriteCondition::Absent,
            0,
            CHECKSUM,
            30,
        )
        .unwrap();

        assert!(signed.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match%3Bx-amz-checksum-sha256"
        ));
        let names: Vec<_> = signed
            .required_headers
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("content-length", "0"),
                ("if-none-match", "*"),
                ("x-amz-checksum-sha256", CHECKSUM),
            ]
        );
    }

    #[test]
    fn match_write_signs_exact_etag_and_changes_with_it() {
        let first = presign_direct_conditional_put(
            &params(),
            DirectWriteCondition::Match("\"one\""),
            5,
            CHECKSUM,
            30,
        )
        .unwrap();
        let second = presign_direct_conditional_put(
            &params(),
            DirectWriteCondition::Match("\"two\""),
            5,
            CHECKSUM,
            30,
        )
        .unwrap();

        assert!(first.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bhost%3Bif-match%3Bx-amz-checksum-sha256"
        ));
        assert_eq!(first.required_headers[1].value, "\"one\"");
        assert_ne!(first.url, second.url);
    }

    #[test]
    fn conditional_write_refuses_weak_etag_and_malformed_checksum() {
        for etag in ["W/\"weak\"", "unquoted", "\"\""] {
            assert!(
                presign_direct_conditional_put(
                    &params(),
                    DirectWriteCondition::Match(etag),
                    1,
                    CHECKSUM,
                    30,
                )
                .is_err()
            );
        }
        // The last value is a non-canonical encoding of the same 32 bytes.
        for checksum in [
            "",
            "AAAA",
            "not base64!",
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV=",
        ] {
            assert!(
                presign_direct_conditional_put(
                    &params(),
                    DirectWriteCondition::Absent,
                    1,
                    checksum,
                    30,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn checksum_head_signs_checksum_mode() {
        let signed = presign_direct_checksum_head(&params(), 30).unwrap();

        assert!(
            signed
                .url
                .contains("X-Amz-SignedHeaders=host%3Bx-amz-checksum-mode")
        );
        assert_eq!(signed.required_headers[0].name, "x-amz-checksum-mode");
        assert_eq!(signed.required_headers[0].value, "ENABLED");
    }
}
