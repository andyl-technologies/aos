//! Case-insensitive ASCII URL scheme prefix helpers.
//!
//! RFC 3986 §3.1 defines URL schemes as case-insensitive ASCII tokens. These
//! pure, zero-dependency helpers let native clients, authoring tools, and the
//! WebAssembly SPA classify and normalize registry URLs consistently without
//! allocating lowercased copies.

/// Returns `true` when `url` begins with `prefix`, matching ASCII letters
/// case-insensitively.
///
/// ```rust
/// use aos_registry_format::url_scheme::has_url_scheme_prefix;
///
/// assert!(has_url_scheme_prefix("HTTPS://example.test", "https://"));
/// assert!(has_url_scheme_prefix("GIT+HTTPS://example.test/reg.git", "git+https://"));
/// assert!(!has_url_scheme_prefix("javascript:alert(1)", "https://"));
/// ```
#[must_use]
pub fn has_url_scheme_prefix(url: &str, prefix: &str) -> bool {
    url.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Strips `prefix` from the start of `url`, matching ASCII letters
/// case-insensitively, and returns the remaining slice.
///
/// Returns `None` when `url` does not start with `prefix` or when `prefix.len()`
/// does not fall on a UTF-8 character boundary.
///
/// ```rust
/// use aos_registry_format::url_scheme::strip_url_scheme_prefix;
///
/// assert_eq!(
///     strip_url_scheme_prefix("GIT+HTTPS://example.test/reg.git", "git+"),
///     Some("HTTPS://example.test/reg.git"),
/// );
/// assert_eq!(strip_url_scheme_prefix("https://example.test", "git+"), None);
/// ```
#[must_use]
pub fn strip_url_scheme_prefix<'a>(url: &'a str, prefix: &str) -> Option<&'a str> {
    if !has_url_scheme_prefix(url, prefix) {
        return None;
    }
    url.get(prefix.len()..)
}

/// Returns `true` when `url` starts with an `http://` or `https://` scheme
/// prefix, matching ASCII letters case-insensitively.
///
/// ```rust
/// use aos_registry_format::url_scheme::is_http_or_https_url;
///
/// assert!(is_http_or_https_url("https://example.test"));
/// assert!(is_http_or_https_url("HTTP://example.test"));
/// assert!(!is_http_or_https_url("file:///srv/registry"));
/// assert!(!is_http_or_https_url("javascript:alert(1)"));
/// ```
#[must_use]
pub fn is_http_or_https_url(url: &str) -> bool {
    has_url_scheme_prefix(url, "http://") || has_url_scheme_prefix(url, "https://")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_prefix_matching_is_ascii_case_insensitive() {
        assert!(has_url_scheme_prefix(
            "HTTPS://example.test/reg",
            "https://"
        ));
        assert!(has_url_scheme_prefix("HtTp://example.test/reg", "http://"));
        assert!(has_url_scheme_prefix(
            "GIT+HTTPS://example.test/reg.git",
            "git+https://"
        ));
        assert!(has_url_scheme_prefix("FILE:///srv/reg", "file://"));
        assert!(!has_url_scheme_prefix("http", "http://"));
        assert!(!has_url_scheme_prefix("", "https://"));
        assert!(!has_url_scheme_prefix("ftp://example.test", "http://"));
    }

    #[test]
    fn strip_scheme_prefix_preserves_remainder_and_handles_boundaries() {
        assert_eq!(
            strip_url_scheme_prefix("GIT+HTTPS://example.test/reg.git", "git+"),
            Some("HTTPS://example.test/reg.git")
        );
        assert_eq!(
            strip_url_scheme_prefix("Git+SSH://git@example.test/reg.git", "git+"),
            Some("SSH://git@example.test/reg.git")
        );
        assert_eq!(
            strip_url_scheme_prefix("FILE:///srv/reg", "file://"),
            Some("/srv/reg")
        );
        assert_eq!(
            strip_url_scheme_prefix("https://example.test", "git+"),
            None
        );
        assert_eq!(strip_url_scheme_prefix("é://example.test", "e"), None);
    }

    #[test]
    fn is_http_or_https_accepts_case_variants_and_rejects_other_schemes() {
        for url in [
            "http://example.test",
            "https://example.test",
            "HTTP://example.test/path",
            "HTTPS://example.test/path",
            "HtTpS://example.test",
        ] {
            assert!(is_http_or_https_url(url), "{url}");
        }

        for url in [
            "GIT+HTTPS://example.test/reg.git",
            "FILE:///srv/reg",
            "git://example.test/reg.git",
            "ssh://git@example.test/reg.git",
            "javascript:alert(1)",
            "data:text/html,<script>",
            "",
        ] {
            assert!(!is_http_or_https_url(url), "{url}");
        }
    }
}
