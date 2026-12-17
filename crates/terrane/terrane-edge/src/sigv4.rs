//! Pure-Rust AWS Signature Version 4 presigned GET URL generator.
//!
//! Signs strictly with `X-Amz-SignedHeaders=host` — deliberately omitting
//! `Range` from signed headers — so clients following `307` redirects from
//! `GET /v1/<domain>/packs/<id>` or URLs returned by `POST /v1/<domain>/presign`
//! can attach arbitrary HTTP `Range: bytes=...` headers directly against S3/R2.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize;

use crate::error::EdgeError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum AWS SigV4 presigned URL validity duration (7 days, in seconds).
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800;

/// Configuration for generating AWS SigV4 presigned GET URLs.
#[derive(Clone, PartialEq, Eq)]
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

impl fmt::Debug for SigV4Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("path_style", &self.path_style)
            .finish()
    }
}

impl Drop for SigV4Config {
    fn drop(&mut self) {
        self.secret_access_key.zeroize();
        if let Some(ref mut token) = self.session_token {
            token.zeroize();
        }
    }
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
    if config.access_key_id.is_empty() || config.secret_access_key.is_empty() {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "access_key_id and secret_access_key must be non-empty",
        });
    }
    validate_region(&config.region)?;
    let (scheme, raw_base_host) = split_endpoint(&config.endpoint)?;
    let base_host = strip_default_port(scheme, raw_base_host);
    // IP literals cannot be used as virtual-hosted subdomains (`<bucket>.127.0.0.1`
    // or `<bucket>.[::1]`), so automatically fall back to path-style addressing.
    let effective_path_style = config.path_style || is_ip_literal_host(base_host);
    validate_bucket(&config.bucket, effective_path_style)?;
    let trimmed_key = validate_object_key(object_key)?;
    let (host, canonical_uri) = if effective_path_style {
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
    if let Some(token) = config.session_token.as_deref().filter(|t| !t.is_empty()) {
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

fn validate_object_key(object_key: &str) -> Result<&str, EdgeError> {
    if object_key.chars().any(char::is_control) {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "object_key must not contain control characters",
        });
    }

    let trimmed = object_key.strip_prefix('/').unwrap_or(object_key);
    if trimmed.is_empty() {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "object_key must be non-empty",
        });
    }

    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(EdgeError::InvalidSigV4Config {
                reason: "object_key must not contain empty, `.`, or `..` path segments",
            });
        }
    }

    Ok(trimmed)
}

fn validate_region(region: &str) -> Result<(), EdgeError> {
    if region.is_empty() {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "region must be non-empty",
        });
    }
    if region
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '@' | '/'))
    {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "region contains forbidden URL or control characters",
        });
    }
    let bytes = region.as_bytes();
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    if !valid_chars || !valid_edges {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "region must contain only ASCII alphanumeric, `-`, or `_` characters",
        });
    }
    Ok(())
}

fn validate_bucket(bucket: &str, path_style: bool) -> Result<(), EdgeError> {
    if bucket.is_empty() {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "bucket must be non-empty",
        });
    }
    if bucket
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
        || bucket == "."
        || bucket == ".."
    {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "bucket contains forbidden URL or control characters",
        });
    }

    if !path_style {
        if bucket.len() > 63 {
            return Err(EdgeError::InvalidSigV4Config {
                reason: "virtual-hosted bucket name exceeds 63 characters",
            });
        }
        for label in bucket.split('.') {
            if label.is_empty()
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || label.starts_with('-')
                || label.ends_with('-')
            {
                return Err(EdgeError::InvalidSigV4Config {
                    reason: "virtual-hosted bucket must consist of lowercase DNS labels",
                });
            }
        }
    }

    Ok(())
}

fn validate_port(port: &str) -> Result<(), EdgeError> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err()
    {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "endpoint port must be a valid TCP port number",
        });
    }
    Ok(())
}

fn validate_host_label(host: &str) -> Result<(), EdgeError> {
    if host.is_empty() {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "endpoint host must be non-empty",
        });
    }
    for label in host.split('.') {
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(EdgeError::InvalidSigV4Config {
                reason: "endpoint host must be a valid hostname or IP address",
            });
        }
    }
    Ok(())
}

fn split_endpoint(endpoint: &str) -> Result<(&str, &str), EdgeError> {
    if endpoint
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '@' | '\\'))
    {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "endpoint contains forbidden URL or control characters",
        });
    }

    let trimmed = endpoint.strip_suffix('/').unwrap_or(endpoint);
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

    if let Some(after_open) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(EdgeError::InvalidSigV4Config {
                reason: "endpoint IPv6 literal is missing closing `]`",
            });
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err(EdgeError::InvalidSigV4Config {
                reason: "endpoint IPv6 literal contains invalid characters",
            });
        }
        if let Some(port) = tail.strip_prefix(':') {
            validate_port(port)?;
        } else if !tail.is_empty() {
            return Err(EdgeError::InvalidSigV4Config {
                reason: "endpoint has unexpected trailing characters after IPv6 host",
            });
        }
    } else if let Some((host, port)) = rest.split_once(':') {
        validate_host_label(host)?;
        validate_port(port)?;
    } else {
        validate_host_label(rest)?;
    }

    Ok((scheme, rest))
}

/// Strips RFC 9110 default TCP ports (`:443` for `https`, `:80` for `http`)
/// from an endpoint `host[:port]` authority so the signed canonical `host`
/// header matches what HTTP clients transmit.
fn strip_default_port<'a>(scheme: &str, authority: &'a str) -> &'a str {
    let default_suffix = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return authority,
    };
    authority.strip_suffix(default_suffix).unwrap_or(authority)
}

/// Returns whether `authority` (`host` or `host:port`) uses a raw IPv4 or
/// bracketed IPv6 literal rather than a DNS hostname.
fn is_ip_literal_host(authority: &str) -> bool {
    if authority.starts_with('[') {
        return true;
    }
    let host_only = match authority.split_once(':') {
        Some((h, _)) => h,
        None => authority,
    };
    host_only.parse::<std::net::Ipv4Addr>().is_ok()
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
        let mut mixed = lower.clone();
        mixed.endpoint = "https://S3.AmazonAWS.COM".to_owned();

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

    #[test]
    fn rejects_invalid_object_keys_endpoints_regions_and_virtual_hosted_buckets() {
        let base_path_style = SigV4Config {
            endpoint: "https://acct.r2.cloudflarestorage.com".to_owned(),
            bucket: "terrane-prod".to_owned(),
            region: "auto".to_owned(),
            access_key_id: "key123".to_owned(),
            secret_access_key: "secret456".to_owned(),
            session_token: None,
            path_style: true,
        };

        // Rejected object keys: empty, slash-only, `//`, trailing slash, `.`, `..`, control chars.
        for bad_key in [
            "",
            "/",
            "//public/packs/a",
            "public//packs/a",
            "public/packs/",
            ".",
            "..",
            "public/./packs",
            "public/../packs",
            "public/packs/a\nb",
            "public/packs/a\r\nb",
            "public/packs/a\0b",
            "public/packs/a\x7fb",
        ] {
            assert!(
                matches!(
                    presign_get_url(&base_path_style, bad_key, 1_700_000_000, 900),
                    Err(EdgeError::InvalidSigV4Config { .. })
                ),
                "object_key {bad_key:?} must be rejected"
            );
        }

        // Rejected endpoints: query, fragment, userinfo, whitespace, control chars, paths, bad port.
        for bad_endpoint in [
            "",
            "ftp://s3.amazonaws.com",
            "https://",
            "https://s3.amazonaws.com/extra",
            "https://s3.amazonaws.com//",
            "https://s3.amazonaws.com?a=1",
            "https://s3.amazonaws.com#frag",
            "https://user@s3.amazonaws.com",
            "https://s3.amazonaws.com bad",
            "https://s3.amazonaws.com\r\n",
            "https://s3.amazonaws.com:notaport",
            "https://s3.amazonaws.com:99999",
            "https://[::1",
        ] {
            let mut cfg = base_path_style.clone();
            cfg.endpoint = bad_endpoint.to_owned();
            assert!(
                matches!(
                    presign_get_url(&cfg, "public/packs/a", 1_700_000_000, 900),
                    Err(EdgeError::InvalidSigV4Config { .. })
                ),
                "endpoint {bad_endpoint:?} must be rejected"
            );
        }

        // Valid IPv6 and port endpoints succeed.
        for good_endpoint in [
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
            "https://acct.r2.cloudflarestorage.com/",
        ] {
            let mut cfg = base_path_style.clone();
            cfg.endpoint = good_endpoint.to_owned();
            assert!(
                presign_get_url(&cfg, "public/packs/a", 1_700_000_000, 900).is_ok(),
                "endpoint {good_endpoint:?} should be accepted"
            );
        }

        // Rejected regions: empty, query, fragment, `@`, slash, whitespace, control chars.
        for bad_region in [
            "",
            "us-east-1?x=1",
            "us-east-1#frag",
            "us-east-1@host",
            "us-east-1/s3",
            "us east 1",
            "us-east-1\n",
            "-us-east-1",
            "us-east-1-",
        ] {
            let mut cfg = base_path_style.clone();
            cfg.region = bad_region.to_owned();
            assert!(
                matches!(
                    presign_get_url(&cfg, "public/packs/a", 1_700_000_000, 900),
                    Err(EdgeError::InvalidSigV4Config { .. })
                ),
                "region {bad_region:?} must be rejected"
            );
        }

        // Rejected virtual-hosted bucket labels.
        let mut base_vhost = base_path_style.clone();
        base_vhost.path_style = false;
        let long_bucket = "a".repeat(64);
        for bad_bucket in [
            "",
            "UpperCase",
            "bad_underscore",
            "-leading-dash",
            "trailing-dash-",
            "bad..dots",
            ".leadingdot",
            "trailingdot.",
            "evil.com?x=1",
            "evil.com#frag",
            "user@evil",
            "bad/slash",
            "bad space",
            "bad\nctrl",
            long_bucket.as_str(),
        ] {
            let mut cfg = base_vhost.clone();
            cfg.bucket = bad_bucket.to_owned();
            assert!(
                matches!(
                    presign_get_url(&cfg, "public/packs/a", 1_700_000_000, 900),
                    Err(EdgeError::InvalidSigV4Config { .. })
                ),
                "virtual-hosted bucket {bad_bucket:?} must be rejected"
            );
        }

        // `now == u64::MAX` timestamp formatting does not overflow.
        assert!(presign_get_url(&base_vhost, "public/packs/a", u64::MAX, 900).is_ok());

        // `Debug` output redacts secrets.
        let mut with_tok = base_vhost.clone();
        with_tok.session_token = Some("super-secret-sts-token".to_owned());
        let dbg = format!("{with_tok:?}");
        assert!(!dbg.contains("secret456"));
        assert!(!dbg.contains("super-secret-sts-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn strips_default_ports_falls_back_on_ip_literals_and_ignores_empty_session_token() {
        let base_https = SigV4Config {
            endpoint: "https://s3.amazonaws.com".to_owned(),
            bucket: "examplebucket".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: None,
            path_style: false,
        };
        let mut https_443 = base_https.clone();
        https_443.endpoint = "https://s3.amazonaws.com:443".to_owned();
        https_443.session_token = Some(String::new());

        let Ok(url_base) = presign_get_url(&base_https, "test.txt", 1_369_353_600, 86_400) else {
            panic!("base presign");
        };
        let Ok(url_443) = presign_get_url(&https_443, "test.txt", 1_369_353_600, 86_400) else {
            panic!("443 presign");
        };
        assert_eq!(
            url_443, url_base,
            ":443 default HTTPS port and empty session_token must match canonical URL"
        );
        assert!(!url_443.contains("X-Amz-Security-Token"));

        let base_http = SigV4Config {
            endpoint: "http://storage.internal".to_owned(),
            bucket: "bkt".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: "AKIA".to_owned(),
            secret_access_key: "SECRET".to_owned(),
            session_token: None,
            path_style: true,
        };
        let mut http_80 = base_http.clone();
        http_80.endpoint = "http://storage.internal:80".to_owned();
        let Ok(u1) = presign_get_url(&base_http, "k/v", 1_700_000_000, 60) else {
            panic!("http base");
        };
        let Ok(u2) = presign_get_url(&http_80, "k/v", 1_700_000_000, 60) else {
            panic!("http 80");
        };
        assert_eq!(u1, u2, ":80 default HTTP port must be stripped");

        // Virtual-hosted mode against IPv4 and IPv6 literals auto-falls back to path-style.
        let ipv4_cfg = SigV4Config {
            endpoint: "http://127.0.0.1:9000".to_owned(),
            bucket: "mybucket".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: "AKIA".to_owned(),
            secret_access_key: "SECRET".to_owned(),
            session_token: Some(String::new()),
            path_style: false,
        };
        let Ok(ipv4_url) = presign_get_url(&ipv4_cfg, "public/packs/a", 1_700_000_000, 60) else {
            panic!("ipv4 presign");
        };
        assert!(
            ipv4_url.starts_with("http://127.0.0.1:9000/mybucket/public/packs/a?"),
            "IPv4 literal must fall back to path-style, got {ipv4_url}"
        );

        let ipv6_cfg = SigV4Config {
            endpoint: "https://[::1]:443".to_owned(),
            bucket: "mybucket".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: "AKIA".to_owned(),
            secret_access_key: "SECRET".to_owned(),
            session_token: None,
            path_style: false,
        };
        let Ok(ipv6_url) = presign_get_url(&ipv6_cfg, "public/packs/a", 1_700_000_000, 60) else {
            panic!("ipv6 presign");
        };
        assert!(
            ipv6_url.starts_with("https://[::1]/mybucket/public/packs/a?"),
            "IPv6 literal with :443 must strip :443 and fall back to path-style, got {ipv6_url}"
        );
    }
}
