//! `url::Url` validation, origin normalization, loopback predicates, same-origin
//! comparison, bearer transport guards, and credential redaction.
//!
//! Pure string-level equivalents that compile to WebAssembly without `url`
//! dependencies live in [`aos_core::net`]. This module layers typed
//! [`url::Url`] helpers on top for native HTTP clients, CLI commands, OCI
//! registries, release tools, and direct-upload flows.

use url::{Host, Url};

pub use aos_core::net::ensure_trailing_slash;

/// Typed failure returned by URL, origin, and bearer transport validation
/// helpers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    /// Input could not be parsed as a valid URL.
    #[error("invalid URL: {0}")]
    Parse(#[from] url::ParseError),
    /// URL uses a scheme other than `http` or `https`.
    #[error("unsupported URL scheme '{scheme}'; expected http or https")]
    UnsupportedScheme {
        /// The rejected scheme name.
        scheme: String,
    },
    /// Caller required `https://` but received `http://`.
    #[error("URL must use https")]
    HttpsRequired,
    /// Caller required `https://` or loopback `http://` but received a
    /// non-loopback `http://` URL.
    #[error("URL must use https (or loopback http)")]
    HttpsOrLoopbackRequired,
    /// URL has no host component.
    #[error("URL lacks a host")]
    MissingHost,
    /// URL contains embedded username or password userinfo.
    #[error("URL must not contain credentials")]
    CredentialsNotAllowed,
    /// URL contains a `?query` component.
    #[error("URL must not contain a query string")]
    QueryNotAllowed,
    /// URL contains a `#fragment` component.
    #[error("URL must not contain a fragment")]
    FragmentNotAllowed,
    /// Origin URL contains a non-root path component.
    #[error("origin URL must not contain a non-root path")]
    NonRootPath,
    /// Plaintext HTTP transport was requested for a bearer credential against a
    /// non-loopback-IP target.
    #[error("refusing to send bearer credentials over non-HTTPS, non-loopback transport")]
    InsecureBearerTransport,
}

/// Reports whether `url`'s host is a strict IP-literal loopback address.
///
/// Matches IPv4 `127.0.0.0/8` and IPv6 `::1` (`[::1]`). Rejects `"localhost"`
/// and all other domain names so credential transport guards cannot be bypassed
/// via DNS or `/etc/hosts` indirection.
#[must_use]
pub fn is_loopback_ip_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(_)) | None => false,
    }
}

/// Reports whether `url`'s host is a loopback IP literal or `"localhost"`.
///
/// Matches IPv4 `127.0.0.0/8`, IPv6 `::1` (`[::1]`), and ASCII case-insensitive
/// `"localhost"`. Intended for local development and test opt-ins; use
/// [`is_loopback_ip_url`] for bearer-token transport guards.
#[must_use]
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Reports whether two URLs share the same origin (scheme, parsed host, and
/// effective port).
///
/// Returns `false` if either URL has no host (opaque origin). Comparing parsed
/// [`url::Host`] values ensures equivalent IPv6 representations match and
/// standard default ports (`:80` for `http`, `:443` for `https`) compare equal
/// to omitted ports.
#[must_use]
pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host().is_some()
        && a.host() == b.host()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Parses and normalizes an HTTP(S) origin string (`scheme://host[:port]`).
///
/// Rejects embedded credentials, query strings, fragments, and non-root paths.
/// Returns the canonical ASCII origin serialization with lowercase scheme and
/// host, no trailing slash, and default ports (`80` / `443`) omitted.
///
/// # Errors
///
/// Returns [`UrlError`] if `raw` fails to parse, uses a non-`http(s)` scheme,
/// uses `http` when `require_https` is `true`, lacks a host, or contains
/// userinfo, a query, a fragment, or a path other than `/`.
pub fn normalize_origin(raw: &str, require_https: bool) -> Result<String, UrlError> {
    let url = Url::parse(raw)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlError::UnsupportedScheme {
            scheme: url.scheme().to_owned(),
        });
    }
    if require_https && url.scheme() != "https" {
        return Err(UrlError::HttpsRequired);
    }
    if url.host().is_none() {
        return Err(UrlError::MissingHost);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlError::CredentialsNotAllowed);
    }
    if url.query().is_some() {
        return Err(UrlError::QueryNotAllowed);
    }
    if url.fragment().is_some() {
        return Err(UrlError::FragmentNotAllowed);
    }
    if url.path() != "/" {
        return Err(UrlError::NonRootPath);
    }

    Ok(url.origin().ascii_serialization())
}

/// Parses and validates an HTTP(S) base URL (which may include a path prefix).
///
/// Rejects non-`http(s)` schemes, missing hosts, embedded userinfo, query
/// strings, and fragments. When `require_https_or_loopback` is `true`,
/// plaintext `http://` is permitted only for loopback hosts accepted by
/// [`is_loopback_url`].
///
/// # Errors
///
/// Returns [`UrlError`] if `raw` cannot be parsed or violates any of the
/// transport or component constraints above.
pub fn validate_base_url(raw: &str, require_https_or_loopback: bool) -> Result<Url, UrlError> {
    let url = Url::parse(raw)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlError::UnsupportedScheme {
            scheme: url.scheme().to_owned(),
        });
    }
    if url.host().is_none() {
        return Err(UrlError::MissingHost);
    }
    if require_https_or_loopback && url.scheme() != "https" && !is_loopback_url(&url) {
        return Err(UrlError::HttpsOrLoopbackRequired);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlError::CredentialsNotAllowed);
    }
    if url.query().is_some() {
        return Err(UrlError::QueryNotAllowed);
    }
    if url.fragment().is_some() {
        return Err(UrlError::FragmentNotAllowed);
    }

    Ok(url)
}

/// Refuses sending bearer credentials over insecure transport.
///
/// Permits `https://` URLs and strict loopback-IP `http://` URLs
/// ([`is_loopback_ip_url`], i.e. `127.0.0.0/8` and `[::1]`). Plaintext
/// `http://localhost` is rejected because hostname resolution can be
/// redirected away from loopback.
///
/// # Errors
///
/// Returns [`UrlError::UnsupportedScheme`] for non-`http(s)` URLs,
/// [`UrlError::MissingHost`] if `url` has no host, or
/// [`UrlError::InsecureBearerTransport`] for plaintext non-loopback-IP URLs.
pub fn reject_insecure_bearer(url: &Url) -> Result<(), UrlError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlError::UnsupportedScheme {
            scheme: url.scheme().to_owned(),
        });
    }
    if url.host().is_none() {
        return Err(UrlError::MissingHost);
    }
    if url.scheme() == "https" || (url.scheme() == "http" && is_loopback_ip_url(url)) {
        return Ok(());
    }

    Err(UrlError::InsecureBearerTransport)
}

/// Redacts embedded userinfo credentials from a URL or DSN string.
///
/// Delegates to [`aos_core::net::redact_url_credentials`] and additionally
/// catches WHATWG whitespace/tab-obfuscated URLs that `url::Url::parse`
/// normalizes before extracting userinfo.
#[must_use]
pub fn redact_url(raw: &str) -> String {
    let redacted = aos_core::net::redact_url_credentials(raw);
    if let Ok(parsed) = Url::parse(&redacted) {
        let has_unredacted_password = parsed.password().is_some_and(|pass| pass != "***");
        let has_unredacted_token = parsed.password().is_none()
            && !parsed.username().is_empty()
            && parsed.username() != "***";
        if has_unredacted_password || has_unredacted_token {
            return aos_core::net::redact_url_credentials(parsed.as_str());
        }
    }
    redacted
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn loopback_url_predicates_distinguish_ip_literals_from_localhost() {
        for strict_ip in [
            "http://127.0.0.1:8080/",
            "http://127.0.0.2:9000/api",
            "http://127.255.255.254/",
            "http://[::1]:8080/",
            "http://[0:0:0:0:0:0:0:1]/",
        ] {
            let url = Url::parse(strict_ip).unwrap();
            assert!(is_loopback_ip_url(&url), "strict IP loopback: {strict_ip}");
            assert!(is_loopback_url(&url), "loopback: {strict_ip}");
        }

        for localhost in [
            "http://localhost:8080/",
            "http://LOCALHOST/",
            "https://LocalHost:8443/v1",
        ] {
            let url = Url::parse(localhost).unwrap();
            assert!(
                !is_loopback_ip_url(&url),
                "strict IP predicate must reject localhost: {localhost}"
            );
            assert!(is_loopback_url(&url), "loopback must accept: {localhost}");
        }

        for non_loopback in [
            "https://example.com/",
            "http://sub.localhost/",
            "http://10.0.0.1/",
            "http://169.254.169.254/",
            "http://[::ffff:127.0.0.1]/",
            "file:///tmp/test",
        ] {
            let url = Url::parse(non_loopback).unwrap();
            assert!(!is_loopback_ip_url(&url), "must reject: {non_loopback}");
            assert!(!is_loopback_url(&url), "must reject: {non_loopback}");
        }
    }

    #[test]
    fn same_origin_matches_default_ports_and_ipv6_forms_and_rejects_mismatches() {
        let pairs_equal = [
            ("https://example.com/a", "https://example.com:443/b?x=1"),
            ("https://EXAMPLE.COM/a", "https://example.com/b"),
            ("http://127.0.0.1/a", "http://127.0.0.1:80/b"),
            ("http://[::1]:8080/a", "http://[0:0:0:0:0:0:0:1]:8080/b"),
        ];
        for (left, right) in pairs_equal {
            let a = Url::parse(left).unwrap();
            let b = Url::parse(right).unwrap();
            assert!(
                same_origin(&a, &b),
                "expected same origin: {left} vs {right}"
            );
        }

        let pairs_different = [
            ("https://example.com/", "http://example.com/"),
            ("https://example.com/", "https://example.com:8443/"),
            ("https://a.example/", "https://b.example/"),
            ("http://127.0.0.1:8080/", "http://127.0.0.2:8080/"),
            ("http://[::1]:8080/", "http://127.0.0.1:8080/"),
            ("file:///tmp/a", "file:///tmp/b"),
            ("data:text/plain,a", "data:text/plain,b"),
        ];
        for (left, right) in pairs_different {
            let a = Url::parse(left).unwrap();
            let b = Url::parse(right).unwrap();
            assert!(
                !same_origin(&a, &b),
                "expected different origin: {left} vs {right}"
            );
        }
    }

    #[test]
    fn normalize_origin_strips_default_ports_and_rejects_non_origin_components() {
        assert_eq!(
            normalize_origin("HTTPS://Example.COM:443/", true).unwrap(),
            "https://example.com"
        );
        assert_eq!(
            normalize_origin("https://example.com:8443", true).unwrap(),
            "https://example.com:8443"
        );
        assert_eq!(
            normalize_origin("HTTP://LocalHost:80/", false).unwrap(),
            "http://localhost"
        );
        assert_eq!(
            normalize_origin("http://[0:0:0:0:0:0:0:1]:8080/", false).unwrap(),
            "http://[::1]:8080"
        );

        assert_eq!(
            normalize_origin("http://example.com", true),
            Err(UrlError::HttpsRequired)
        );
        assert!(matches!(
            normalize_origin("ftp://example.com", false),
            Err(UrlError::UnsupportedScheme { .. })
        ));
        assert_eq!(
            normalize_origin("https://user:pass@example.com", true),
            Err(UrlError::CredentialsNotAllowed)
        );
        assert_eq!(
            normalize_origin("https://example.com/path", true),
            Err(UrlError::NonRootPath)
        );
        assert_eq!(
            normalize_origin("https://example.com?x=1", true),
            Err(UrlError::QueryNotAllowed)
        );
        assert_eq!(
            normalize_origin("https://example.com#frag", true),
            Err(UrlError::FragmentNotAllowed)
        );
    }

    #[test]
    fn validate_base_url_enforces_scheme_loopback_and_component_hygiene() {
        let prefixed = validate_base_url("https://hub.example/prefix/", true).unwrap();
        assert_eq!(prefixed.as_str(), "https://hub.example/prefix/");

        assert!(validate_base_url("http://127.0.0.1:8080/v1/", true).is_ok());
        assert!(validate_base_url("http://127.0.0.2:8080/", true).is_ok());
        assert!(validate_base_url("http://[::1]:8080/", true).is_ok());
        assert!(validate_base_url("http://localhost:8080/", true).is_ok());

        assert_eq!(
            validate_base_url("http://remote.example/", true),
            Err(UrlError::HttpsOrLoopbackRequired)
        );
        assert!(validate_base_url("http://remote.example/", false).is_ok());

        assert!(matches!(
            validate_base_url("file:///tmp/hub", false),
            Err(UrlError::UnsupportedScheme { .. })
        ));
        assert_eq!(
            validate_base_url("https://user:pass@hub.example/", false),
            Err(UrlError::CredentialsNotAllowed)
        );
        assert_eq!(
            validate_base_url("https://hub.example/?q=1", false),
            Err(UrlError::QueryNotAllowed)
        );
        assert_eq!(
            validate_base_url("https://hub.example/#frag", false),
            Err(UrlError::FragmentNotAllowed)
        );
    }

    #[test]
    fn reject_insecure_bearer_allows_https_and_strict_loopback_ips_only() {
        for allowed in [
            "https://hub.example",
            "https://hub.example:8443/api",
            "http://127.0.0.1:8080",
            "http://127.0.0.2:8080/api",
            "http://[::1]:8080",
        ] {
            let url = Url::parse(allowed).unwrap();
            assert!(
                reject_insecure_bearer(&url).is_ok(),
                "expected bearer transport to be allowed: {allowed}"
            );
        }

        // Plaintext `localhost` MUST be rejected for bearer credentials.
        for rejected in [
            "http://localhost:8080",
            "http://LOCALHOST:8080",
            "http://hub.example",
            "http://10.0.0.1:8080",
            "http://169.254.169.254/",
        ] {
            let url = Url::parse(rejected).unwrap();
            assert_eq!(
                reject_insecure_bearer(&url),
                Err(UrlError::InsecureBearerTransport),
                "expected bearer transport to be rejected: {rejected}"
            );
        }

        let ftp = Url::parse("ftp://127.0.0.1/").unwrap();
        assert!(matches!(
            reject_insecure_bearer(&ftp),
            Err(UrlError::UnsupportedScheme { .. })
        ));
    }

    #[test]
    fn redact_url_strips_standard_malformed_and_whitespace_obfuscated_credentials() {
        assert_eq!(
            redact_url("https://user:secret@example.com/path"),
            "https://user:***@example.com/path"
        );
        assert_eq!(
            redact_url("https://ghp_secret@github.com/org/repo"),
            "https://***@github.com/org/repo"
        );
        assert_eq!(
            redact_url("postgresql://app:s3cret@bad host:5432/hub"),
            "postgresql://app:***@bad host:5432/hub"
        );
        // Leading whitespace / embedded tab parsed away by WHATWG URL parsing.
        let padded = redact_url("  https://user:s3cret@example.com/path  ");
        assert!(!padded.contains("s3cret"), "secret leaked: {padded}");
        assert!(padded.contains("user:***@example.com/path"));

        let tabbed = redact_url("ht\ttp://user:s3cret@example.com/path");
        assert!(!tabbed.contains("s3cret"), "secret leaked: {tabbed}");
        assert!(tabbed.contains("user:***@example.com/path"));

        assert_eq!(
            redact_url("https://example.com/no-creds"),
            "https://example.com/no-creds"
        );
        assert_eq!(redact_url("not a url"), "not a url");
    }
}
