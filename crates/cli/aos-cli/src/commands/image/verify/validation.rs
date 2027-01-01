//! URL, filename, SHA-256 digest, and bearer-transport validation for image downloads.

use anyhow::{Context, Result, bail};

use crate::error::CliError;

pub(in super::super) use aos_http::url::same_origin;

pub(in super::super) fn validate_filename(filename: &str) -> Result<()> {
    if filename.is_empty()
        || filename.len() > 128
        || !filename.is_ascii()
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !filename
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || filename.contains("..")
    {
        bail!("Hub returned an unsafe image filename");
    }
    Ok(())
}

pub(in super::super) fn validate_sha256(value: &str) -> Result<()> {
    if !aos_core::digest::is_lower_hex_len(value, 64) {
        bail!("Hub returned an invalid image SHA-256");
    }
    Ok(())
}

pub(in super::super) fn validate_download_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("Hub returned an invalid image download URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("Hub returned an unsafe image download URL");
    }
    Ok(url)
}

pub(in super::super) fn validate_cache_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("Hub returned an invalid image cache URL")?;
    let allowed_scheme = url.scheme() == "https"
        || (url.scheme() == "http" && aos_http::url::is_loopback_ip_url(&url));
    if !allowed_scheme
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Hub returned an unsafe image cache URL");
    }
    Ok(url)
}

/// Returns whether `hub` is a valid HTTP(S) origin whose transport permits
/// sending bearer credentials or refresh tokens (HTTPS or IP-literal loopback).
pub(in super::super) fn hub_allows_bearer_transport(hub: &str) -> Result<bool> {
    let url = reqwest::Url::parse(hub)
        .map_err(|err| CliError::invalid_argument(format!("invalid Hub URL '{hub}': {err}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(CliError::invalid_argument(format!(
            "invalid Hub URL '{hub}': expected an http(s) URL with a host"
        )));
    }
    Ok(aos_http::url::reject_insecure_bearer(&url).is_ok())
}

pub(in super::super) fn reject_insecure_bearer(hub: &str, token: Option<&str>) -> Result<()> {
    let allows_bearer = hub_allows_bearer_transport(hub)?;
    if token.is_some() && !allows_bearer {
        return Err(CliError::invalid_argument(
            "refusing to send an image bearer token over non-HTTPS, non-loopback Hub transport",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_sha256_accepts_lowercase_hex_and_rejects_malformed() {
        assert!(validate_sha256(&"a".repeat(64)).is_ok());
        assert!(validate_sha256(&"0123456789abcdef".repeat(4)).is_ok());
        assert!(validate_sha256(&"A".repeat(64)).is_err());
        assert!(validate_sha256(&"a".repeat(63)).is_err());
        assert!(validate_sha256(&"a".repeat(65)).is_err());
        assert!(validate_sha256(&format!("{}g", "a".repeat(63))).is_err());
    }

    #[test]
    fn validate_cache_url_enforces_https_or_loopback_and_rejects_query_or_creds() {
        assert!(validate_cache_url("https://cache.example/aos").is_ok());
        assert!(validate_cache_url("http://127.0.0.1:8080/cache").is_ok());
        assert!(validate_cache_url("http://[::1]:8080/cache").is_ok());

        assert!(validate_cache_url("http://cache.example/aos").is_err());
        assert!(validate_cache_url("https://user:pass@cache.example/aos").is_err());
        assert!(validate_cache_url("https://cache.example/aos?sig=1").is_err());
        assert!(validate_cache_url("https://cache.example/aos#frag").is_err());
        assert!(validate_cache_url("file:///tmp/cache").is_err());
    }

    #[test]
    fn reject_insecure_bearer_blocks_plaintext_remote_tokens_only() {
        assert!(reject_insecure_bearer("https://hub.example", Some("tok")).is_ok());
        assert!(reject_insecure_bearer("http://127.0.0.1:8080", Some("tok")).is_ok());
        assert!(reject_insecure_bearer("http://[::1]:8080", Some("tok")).is_ok());
        assert!(reject_insecure_bearer("http://hub.example", None).is_ok());

        assert!(reject_insecure_bearer("http://hub.example", Some("tok")).is_err());
        assert!(reject_insecure_bearer("ftp://hub.example", None).is_err());
        assert!(reject_insecure_bearer("not a url", Some("tok")).is_err());
    }
}
