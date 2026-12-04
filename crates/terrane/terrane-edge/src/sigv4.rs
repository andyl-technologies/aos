//! Pure-Rust AWS Signature Version 4 presigned GET URL generator.
//!
//! Signs strictly with `X-Amz-SignedHeaders=host` — deliberately omitting
//! `Range` from signed headers — so clients following `307` redirects from
//! `GET /v1/<domain>/packs/<id>` or URLs returned by `POST /v1/<domain>/presign`
//! can attach arbitrary HTTP `Range: bytes=...` headers directly against S3/R2.

use hmac::{Hmac, Mac};
use sha2::{Digest as _, Sha256};

use crate::error::EdgeError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum AWS SigV4 presigned URL validity duration (7 days, in seconds).
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;

/// Configuration for generating AWS SigV4 presigned GET URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Config {
    /// Base endpoint URL (`https://<host>` or `http://<host>:<port>`), without trailing slash.
    pub endpoint: String,
    /// Target bucket name.
    pub bucket: String,
    /// AWS/R2 signing region (e.g. `"auto"` for R2 or `"us-east-1"` for S3).
    pub region: String,
    /// Access key ID.
    pub access_key_id: String,
    /// Secret access key.
    pub secret_access_key: String,
    /// Optional temporary STS session token (`X-Amz-Security-Token`).
    pub session_token: Option<String>,
    /// Use path-style URLs (`https://<endpoint>/<bucket>/<key>`) when `true`,
    /// or virtual-hosted style (`https://<bucket>.<host>/<key>`) when `false`.
    pub path_style: bool,
}

/// Generates an AWS SigV4 presigned GET URL for `object_key` starting at
/// explicit Unix timestamp `now` and valid for `expires_secs` seconds.
///
/// The resulting URL signs only the `host` header (`X-Amz-SignedHeaders=host`)
/// and uses `UNSIGNED-PAYLOAD`, allowing callers to supply any `Range` header
/// when fetching from the bucket.
///
/// # Errors
///
/// Returns [`EdgeError::InvalidSigV4Config`] if `endpoint`, `bucket`, `region`,
/// credentials, or `expires_secs` (`1..=604800`) are invalid.
pub fn presign_get_url(
    config: &SigV4Config,
    object_key: &str,
    now: u64,
    expires_secs: u64,
) -> Result<String, EdgeError> {
    if expires_secs == 0 || expires_secs > MAX_SIGV4_EXPIRES_SECS {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "expires_secs must be between 1 and 604800",
        });
    }
    if config.bucket.is_empty()
        || config.region.is_empty()
        || config.access_key_id.is_empty()
        || config.secret_access_key.is_empty()
    {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "bucket, region, access_key_id, and secret_access_key must be non-empty",
        });
    }

    let (scheme, base_host) = split_endpoint(&config.endpoint)?;
    let trimmed_key = object_key.trim_start_matches('/');
    let (host, canonical_uri) = if config.path_style {
        let uri = format!(
            "/{}/{}",
            aws_uri_encode(&config.bucket, true),
            aws_uri_encode(trimmed_key, false)
        );
        (base_host.to_owned(), uri)
    } else {
        let host = format!("{}.{base_host}", config.bucket);
        let uri = format!("/{}", aws_uri_encode(trimmed_key, false));
        (host, uri)
    };

    let (date_stamp, amz_date) = format_amz_timestamps(now);
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", config.region);
    let credential = format!("{}/{credential_scope}", config.access_key_id);

    // Query parameters MUST be sorted lexicographically by parameter name.
    // `X-Amz-SignedHeaders` is strictly `host` (never `range`).
    let mut query_params = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", aws_uri_encode(&credential, true)),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", expires_secs.to_string()),
    ];
    if let Some(token) = &config.session_token {
        query_params.push(("X-Amz-Security-Token", aws_uri_encode(token, true)));
    }
    query_params.push(("X-Amz-SignedHeaders", "host".to_owned()));

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_host = host.to_ascii_lowercase();
    let canonical_headers = format!("host:{canonical_host}\n");
    let signed_headers = "host";
    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let signing_key =
        derive_signing_key(&config.secret_access_key, &date_stamp, &config.region, "s3")?;
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    Ok(format!(
        "{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

fn split_endpoint(endpoint: &str) -> Result<(&str, &str), EdgeError> {
    let trimmed = endpoint.trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "endpoint must begin with http:// or https://",
        });
    };
    if rest.is_empty() || rest.contains('/') {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "endpoint must be scheme://host[:port] without path segments",
        });
    }
    Ok((scheme, rest))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], EdgeError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| EdgeError::InvalidSigV4Config {
        reason: "failed to initialize HMAC-SHA256",
    })?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn derive_signing_key(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<[u8; 32], EdgeError> {
    let mut k_secret = Vec::with_capacity(4 + secret.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret.as_bytes());

    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

/// AWS SigV4 URI encoding: unreserved bytes (`A-Za-z0-9-_.~`) stay literal;
/// `/` stays literal only when `encode_slash` is `false`; all other bytes use
/// uppercase `%XX`.
fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[usize::from(b >> 4)]));
            out.push(char::from(HEX_UPPER[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// Converts a Unix timestamp (seconds since 1970-01-01T00:00:00Z) to
/// `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` using Howard Hinnant's civil-from-days
/// integer algorithm (no wall-clock or external date crate dependency).
fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_aws_sigv4_s3_presigned_get_vector() {
        // Official AWS SigV4 S3 query-string authentication example:
        // https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
        let config = SigV4Config {
            endpoint: "https://s3.amazonaws.com".to_owned(),
            bucket: "examplebucket".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: None,
            path_style: false,
        };

        // 2013-05-24T00:00:00Z
        let Ok(url) = presign_get_url(&config, "test.txt", 1_369_353_600, 86_400) else {
            panic!("presign failed");
        };
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt?\
             X-Amz-Algorithm=AWS4-HMAC-SHA256&\
             X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&\
             X-Amz-Date=20130524T000000Z&\
             X-Amz-Expires=86400&\
             X-Amz-SignedHeaders=host&\
             X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
        // `Range` must NEVER appear in X-Amz-SignedHeaders.
        assert!(url.contains("X-Amz-SignedHeaders=host&"));
        assert!(!url.contains("range"));
    }

    #[test]
    fn path_style_r2_presign_and_session_token_ordering() {
        let config = SigV4Config {
            endpoint: "https://acct.r2.cloudflarestorage.com".to_owned(),
            bucket: "terrane-prod".to_owned(),
            region: "auto".to_owned(),
            access_key_id: "key123".to_owned(),
            secret_access_key: "secret456".to_owned(),
            session_token: Some("tok/en+1".to_owned()),
            path_style: true,
        };

        let Ok(url) = presign_get_url(
            &config,
            "public/packs/ab/abcdef-0000.pack",
            1_700_000_000,
            900,
        ) else {
            panic!("presign r2");
        };
        assert!(url.starts_with(
            "https://acct.r2.cloudflarestorage.com/terrane-prod/public/packs/ab/abcdef-0000.pack?"
        ));
        assert!(url.contains(
            "X-Amz-Expires=900&X-Amz-Security-Token=tok%2Fen%2B1&X-Amz-SignedHeaders=host&"
        ));
        assert!(url.contains("X-Amz-Date=20231114T221320Z"));
    }

    #[test]
    fn canonical_host_header_is_lowercased_for_sigv4() {
        let lower = SigV4Config {
            endpoint: "https://s3.amazonaws.com".to_owned(),
            bucket: "examplebucket".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: None,
            path_style: false,
        };
        let mixed = SigV4Config {
            endpoint: "https://S3.AmazonAWS.COM".to_owned(),
            ..lower.clone()
        };

        let Ok(url_lower) = presign_get_url(&lower, "test.txt", 1_369_353_600, 86_400) else {
            panic!("lower presign");
        };
        let Ok(url_mixed) = presign_get_url(&mixed, "test.txt", 1_369_353_600, 86_400) else {
            panic!("mixed presign");
        };
        let sig_lower = url_lower.split("X-Amz-Signature=").nth(1);
        let sig_mixed = url_mixed.split("X-Amz-Signature=").nth(1);
        assert_eq!(sig_lower, sig_mixed);
    }
}
