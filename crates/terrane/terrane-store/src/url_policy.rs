//! Endpoint URL transport-security validation shared across Gateway, S3, and
//! GCS clients.

use url::{Host, Url};

use crate::error::StoreError;

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(Host::Domain(domain)) => {
            domain.eq_ignore_ascii_case("localhost") || domain.eq_ignore_ascii_case("localhost.")
        }
        None => false,
    }
}

/// Validates that `url` uses `https://` unless targeting a loopback host
/// (`localhost`, `127.0.0.0/8`, `::1`) or `allow_insecure_http` is explicitly
/// set to `true`.
///
/// Non-HTTP(S) schemes (such as `file://` or `ftp://`) and hostless URLs are
/// always rejected regardless of `allow_insecure_http`.
///
/// # Errors
///
/// Returns [`StoreError::Http`] if `url` uses a non-HTTP(S) scheme, lacks a
/// host, or uses plaintext `http://` for a non-loopback host without
/// `allow_insecure_http`.
pub fn validate_https_unless_loopback(
    url: &Url,
    allow_insecure_http: bool,
) -> Result<(), StoreError> {
    if url.host().is_none() {
        return Err(StoreError::Http {
            status: None,
            message: format!("endpoint URL `{url}` is missing a host"),
        });
    }

    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            if is_loopback_host(url) || allow_insecure_http {
                Ok(())
            } else {
                Err(StoreError::Http {
                    status: None,
                    message: format!(
                        "refusing plaintext http:// endpoint `{url}` for non-loopback host \
                         (use https:// or explicitly enable allow_insecure_http)"
                    ),
                })
            }
        }
        other => Err(StoreError::Http {
            status: None,
            message: format!("refusing unsupported endpoint URL scheme `{other}` in `{url}`"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Url {
        match Url::parse(raw) {
            Ok(u) => u,
            Err(err) => panic!("parse url `{raw}`: {err}"),
        }
    }

    #[test]
    fn https_and_loopback_http_are_allowed_while_remote_http_fails_closed() {
        assert!(validate_https_unless_loopback(&parse("https://cache.example.com"), false).is_ok());
        assert!(validate_https_unless_loopback(&parse("http://127.0.0.1:8080"), false).is_ok());
        assert!(validate_https_unless_loopback(&parse("http://127.0.0.2:9000/s3"), false).is_ok());
        assert!(validate_https_unless_loopback(&parse("http://[::1]:8080"), false).is_ok());
        assert!(validate_https_unless_loopback(&parse("http://localhost:8080"), false).is_ok());
        assert!(validate_https_unless_loopback(&parse("http://LOCALHOST.:8080"), false).is_ok());

        assert!(
            validate_https_unless_loopback(&parse("http://cache.example.com:8080"), false).is_err()
        );
        assert!(validate_https_unless_loopback(&parse("http://10.0.0.5:9000"), false).is_err());
        assert!(
            validate_https_unless_loopback(&parse("http://cache.example.com:8080"), true).is_ok()
        );

        assert!(validate_https_unless_loopback(&parse("ftp://127.0.0.1/path"), true).is_err());
        assert!(validate_https_unless_loopback(&parse("file:///tmp/store"), true).is_err());
    }
}
