//! Pure-Rust IPv4/IPv6 global-routability predicates, cloud-metadata and
//! link-local guards, loopback host checks, URL string helpers, and HTTP header
//! parsers (`Content-Range`, `Authorization: Bearer`).
//!
//! These helpers evaluate IANA special-purpose address registries, URL
//! strings, and HTTP header values without performing any DNS resolution,
//! socket I/O, or native URL parsing, so they remain portable across native
//! and WebAssembly targets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// AWS EC2 IPv6 instance metadata service address (`fd00:ec2::254`).
const AWS_IPV6_METADATA_SEGMENTS: [u16; 8] = [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];

/// Reports whether an IP address is globally routable (not local, private,
/// reserved, documentation, or tunnel-embedded).
///
/// Rejects IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) because they lie
/// outside IPv6 global unicast space (`2000::/3`). Use
/// [`is_global_ip_unwrapping_ipv4_mapped`] when callers intentionally permit
/// dual-stack `::ffff:a.b.c.d` addresses targeting globally routable IPv4 hosts.
#[must_use]
pub fn is_global_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => is_global_ipv6(v6),
    }
}

/// Reports whether an IP address is globally routable, unwrapping IPv4-mapped
/// IPv6 addresses (`::ffff:a.b.c.d`) to evaluate their embedded IPv4 address.
///
/// Unlike strict [`is_global_ip`], which rejects all of `::ffff:0:0/96` as
/// outside `2000::/3`, this helper inspects `v6.to_ipv4_mapped()` and delegates
/// to [`is_global_ipv4`]. All IANA special-purpose checks of
/// [`is_global_ipv4`] and [`is_global_ipv6`] still apply, and deprecated
/// IPv4-compatible IPv6 addresses (`::a.b.c.d`) remain rejected.
#[must_use]
pub fn is_global_ip_unwrapping_ipv4_mapped(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| is_global_ipv6(v6), is_global_ipv4),
    }
}

/// Reports whether `address` is a link-local or cloud instance metadata
/// address that must stay blocked even under operator private-network
/// exemptions.
///
/// Matches:
/// - IPv4 link-local `169.254.0.0/16` (including IMDS `169.254.169.254` and
///   ECS task metadata `169.254.170.2`),
/// - IPv6 link-local `fe80::/10`,
/// - AWS EC2 IPv6 IMDS `fd00:ec2::254`, and
/// - IPv4-mapped (`::ffff:169.254.0.0/112`) and deprecated IPv4-compatible
///   (`::169.254.0.0/112`) encodings of the IPv4 link-local range.
#[must_use]
pub fn is_metadata_or_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = segs == AWS_IPV6_METADATA_SEGMENTS;
            let is_embedded_v4_link_local = v6.to_ipv4().is_some_and(|v4| v4.is_link_local());
            is_link_local || is_aws_imds_v6 || is_embedded_v4_link_local
        }
    }
}

/// Reports whether an IPv4 address is globally routable (not local/internal).
///
/// Rejects every IANA special-purpose range that is not globally reachable.
/// Standard-library `is_shared`, `is_benchmarking`, and `is_documentation`
/// helpers remain unstable, so those blocks are matched explicitly alongside
/// loopback, private, link-local, unspecified, broadcast, multicast, and
/// reserved ranges.
#[must_use]
pub fn is_global_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 100.64.0.0/10 — RFC 6598 carrier-grade NAT shared address space.
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    // 192.0.0.0/24 — RFC 6890 IETF protocol assignments.
    let is_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    // 198.18.0.0/15 — RFC 2544 benchmarking.
    let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
    // Documentation ranges (RFC 5737): TEST-NET-1, TEST-NET-2, TEST-NET-3.
    let is_documentation = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);

    !(v4.is_loopback()           // 127.0.0.0/8
        || v4.is_private()        // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local()     // 169.254.0.0/16 (cloud metadata)
        || v4.is_unspecified()    // 0.0.0.0
        || v4.is_broadcast()      // 255.255.255.255
        || o[0] == 0              // 0.0.0.0/8
        || is_cgnat               // 100.64.0.0/10
        || is_protocol            // 192.0.0.0/24
        || is_benchmarking        // 198.18.0.0/15
        || is_documentation       // 192.0.2/24, 198.51.100/24, 203.0.113/24
        || o[0] >= 224) // multicast 224/4 and reserved/future-use 240/4
}

/// Reports whether an IPv6 address is globally routable (not local/internal).
///
/// Requires the address to lie within global unicast space (`2000::/3`) and
/// excludes documentation, benchmarking, ORCHID, Teredo, 6to4, discard,
/// local translation, unique-local, link-local, site-local, loopback,
/// unspecified, and multicast prefixes. IPv4-mapped IPv6 addresses
/// (`::ffff:0:0/96`) are rejected because they fall outside `2000::/3`.
#[must_use]
pub fn is_global_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0; // fec0::/10 (deprecated)
    let is_multicast = (segs[0] & 0xff00) == 0xff00; // ff00::/8
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0; // /48
    let is_orchid = segs[0] == 0x2001 && matches!(segs[1] & 0xfff0, 0x0010 | 0x0020); // /28
    let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0; // /64
    let is_local_translation = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1; // /48
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0; // 2001:0000::/32
    let is_6to4 = segs[0] == 0x2002; // embeds an IPv4 address; reject tunnel bypasses
    let is_global_unicast_space = (segs[0] & 0xe000) == 0x2000; // 2000::/3

    !(v6.is_loopback()
        || v6.is_unspecified()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_multicast
        || is_documentation
        || is_benchmarking
        || is_orchid
        || is_discard
        || is_local_translation
        || is_teredo
        || is_6to4)
        && is_global_unicast_space
}

/// Returns `base` with a trailing `/` so relative path segments join cleanly.
///
/// If `base` already ends with `/`, it is returned unchanged; otherwise a
/// single `/` is appended.
#[must_use]
pub fn ensure_trailing_slash(base: &str) -> String {
    if base.ends_with('/') {
        base.to_owned()
    } else {
        format!("{base}/")
    }
}

/// Strips an ASCII case-insensitive `<scheme>://` prefix from `url`, returning
/// the slice immediately following `://`.
///
/// Matches the scheme name ASCII case-insensitively per RFC 3986. Accepts
/// `scheme` either as a bare RFC 3986 scheme name (such as `"https"`) or with
/// a trailing `"://"` delimiter (such as `"https://"`). Returns `None` if
/// `scheme` is not a valid RFC 3986 scheme (`ALPHA *( ALPHA / DIGIT / "+" /
/// "-" / "." )`) or if `url` does not begin with `<scheme>://`.
///
/// Performs prefix matching on raw UTF-8 bytes before slicing at a verified
/// ASCII boundary, so multi-byte UTF-8 characters anywhere in `url` never
/// trigger char-boundary panics.
#[must_use]
pub fn strip_scheme_ascii_case<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    let bare = scheme.strip_suffix("://").unwrap_or(scheme);
    let bare_bytes = bare.as_bytes();
    let first = *bare_bytes.first()?;
    if !first.is_ascii_alphabetic()
        || !bare_bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }

    let url_bytes = url.as_bytes();
    let sep_start = bare_bytes.len();
    let rest_start = sep_start.checked_add(3)?;
    if url_bytes.len() < rest_start {
        return None;
    }
    if !url_bytes[..sep_start].eq_ignore_ascii_case(bare_bytes)
        || &url_bytes[sep_start..rest_start] != b"://"
    {
        return None;
    }

    url.get(rest_start..)
}

/// Reports whether `url` begins with `<scheme>://`, matching `scheme`
/// ASCII case-insensitively per RFC 3986.
///
/// Accepts `scheme` either as a bare RFC 3986 scheme name (such as `"https"`)
/// or with a trailing `"://"` delimiter (such as `"https://"`).
#[must_use]
pub fn has_scheme_ascii_case(url: &str, scheme: &str) -> bool {
    strip_scheme_ascii_case(url, scheme).is_some()
}

/// Redacts embedded userinfo credentials from a URL or DSN string.
///
/// Operates purely on the string form (`scheme://user:pass@host...` becomes
/// `scheme://user:***@host...`, while token-only `scheme://token@host...` and
/// password-only `scheme://:pass@host...` become `scheme://***@host...`).
/// Because it does not rely on strict URL parsing, credentials are stripped
/// even from database DSNs or malformed URLs that a strict parser would reject.
///
/// Strings without an authority userinfo component (no `://`, or no `@` before
/// the authority ends at `/`, `?`, or `#`) are returned unchanged.
#[must_use]
pub fn redact_url_credentials(raw: &str) -> String {
    let Some(scheme_sep) = raw.find("://") else {
        return raw.to_owned();
    };

    let scheme = &raw[..scheme_sep];
    if scheme.is_empty()
        || scheme
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return raw.to_owned();
    }

    let authority_start = scheme_sep + 3;
    let after_scheme = &raw[authority_start..];
    let authority_len = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_len];

    // Use the rightmost `@` in the authority so an unencoded `@` inside a
    // password does not split userinfo early and leak the remaining bytes.
    let Some(at_pos) = authority.rfind('@') else {
        return raw.to_owned();
    };

    let userinfo = &authority[..at_pos];
    if userinfo.is_empty() {
        return raw.to_owned();
    }

    let host_and_rest = &after_scheme[at_pos + 1..];
    match userinfo.split_once(':') {
        Some((user, _)) if !user.is_empty() => {
            format!("{scheme}://{user}:***@{host_and_rest}")
        }
        _ => format!("{scheme}://***@{host_and_rest}"),
    }
}

/// Reports whether `host` is a strict IP-literal loopback address.
///
/// Accepts any IPv4 address in `127.0.0.0/8` as well as IPv6 loopback in
/// either bare (`::1`) or URL-bracketed (`[::1]`) form. Rejects `"localhost"`
/// and all other hostnames, making this suitable for bearer-token transport
/// guards where DNS or `/etc/hosts` indirection must not be trusted.
#[must_use]
pub fn is_loopback_ip_host_str(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }

    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Reports whether `host` is a loopback IP literal or `"localhost"`.
///
/// Accepts `127.0.0.0/8`, `::1`, bracketed `[::1]` (as returned by
/// `url::Url::host_str()`), and ASCII case-insensitive `"localhost"`. Intended
/// for development/test loopback opt-ins where `"localhost"` is explicitly
/// permitted; use [`is_loopback_ip_host_str`] for strict credential transport
/// guards.
#[must_use]
pub fn is_loopback_host_str(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || is_loopback_ip_host_str(host)
}

/// Parsed HTTP `Content-Range` byte range per RFC 9110.
///
/// Represents `bytes <start>-<end>/<total>` or `bytes <start>-<end>/*` with
/// guaranteed invariants `start <= end` and, when `total` is `Some(total)`,
/// `end < total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentRange {
    /// Inclusive zero-based first byte offset.
    pub start: u64,
    /// Inclusive zero-based last byte offset (`start <= end`).
    pub end: u64,
    /// Complete representation length in bytes, or `None` when the header
    /// carries `*` (`bytes start-end/*`).
    pub total: Option<u64>,
}

/// Strictly parses an HTTP `Content-Range` header of the form
/// `bytes <start>-<end>/<total|*>` per RFC 9110.
///
/// Rejects:
/// - units other than `bytes`,
/// - unsatisfied range responses (`bytes */<total>`),
/// - non-digit characters, signs (`+`/`-`), internal spaces, leading zeros on
///   multi-digit integers, or `u64` overflow,
/// - inverted ranges (`start > end`), and
/// - out-of-bounds endpoints (`end >= total`, including `total == 0`).
#[must_use]
pub fn parse_content_range(header: &str) -> Option<ContentRange> {
    let trimmed = header.trim_ascii();
    let rest = trimmed.strip_prefix("bytes ")?;
    let (range, total_raw) = rest.split_once('/')?;
    let (start_raw, end_raw) = range.split_once('-')?;

    let start = parse_strict_u64(start_raw)?;
    let end = parse_strict_u64(end_raw)?;
    if start > end {
        return None;
    }

    let total = if total_raw == "*" {
        None
    } else {
        let parsed = parse_strict_u64(total_raw)?;
        if end >= parsed {
            return None;
        }
        Some(parsed)
    };

    Some(ContentRange { start, end, total })
}

/// Parses a canonical base-10 `u64` with ASCII digits only and no leading
/// zeros on multi-digit values.
fn parse_strict_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// Extracts the token from an HTTP `Authorization: Bearer <token>` header
/// value.
///
/// Matches the `Bearer` authentication scheme ASCII case-insensitively per
/// RFC 9110 and RFC 6750, trims optional leading/trailing ASCII whitespace and
/// spaces/tabs separating the scheme from the token, and rejects empty tokens
/// or tokens containing ASCII whitespace or control characters.
#[must_use]
pub fn extract_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim_ascii();
    let scheme_end = trimmed
        .bytes()
        .position(|byte| byte == b' ' || byte == b'\t')?;
    let (scheme, rest) = trimmed.split_at(scheme_end);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }

    let token = rest.trim_ascii_start();
    if token.is_empty()
        || token
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return None;
    }

    Some(token)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ensure_trailing_slash_appends_single_slash_when_missing() {
        assert_eq!(
            ensure_trailing_slash("https://hub.example"),
            "https://hub.example/"
        );
        assert_eq!(
            ensure_trailing_slash("https://hub.example/"),
            "https://hub.example/"
        );
        assert_eq!(
            ensure_trailing_slash("https://hub.example/prefix"),
            "https://hub.example/prefix/"
        );
        assert_eq!(
            ensure_trailing_slash("https://hub.example/prefix/"),
            "https://hub.example/prefix/"
        );
        assert_eq!(ensure_trailing_slash(""), "/");
    }

    #[test]
    fn scheme_ascii_case_matches_and_strips_case_insensitively() {
        for (url, scheme, expected) in [
            ("https://example.com/a", "https", Some("example.com/a")),
            ("HTTPS://example.com/a", "https", Some("example.com/a")),
            ("HtTpS://example.com/a", "HTTPS", Some("example.com/a")),
            ("HTTPS://example.com/a", "https://", Some("example.com/a")),
            ("HTTP://localhost:8080/x", "http", Some("localhost:8080/x")),
            ("FILE:///srv/registry", "file", Some("/srv/registry")),
            ("File:///srv/registry", "file://", Some("/srv/registry")),
            ("S3://bucket/prefix", "s3", Some("bucket/prefix")),
            (
                "SSH://git@example.com/repo",
                "ssh",
                Some("git@example.com/repo"),
            ),
            (
                "git+https://example.com/r",
                "GIT+HTTPS",
                Some("example.com/r"),
            ),
            ("https://", "https", Some("")),
            ("HTTPS://exämple.com/🚀", "https", Some("exämple.com/🚀")),
        ] {
            assert_eq!(
                strip_scheme_ascii_case(url, scheme),
                expected,
                "strip_scheme_ascii_case({url:?}, {scheme:?})"
            );
            assert_eq!(
                has_scheme_ascii_case(url, scheme),
                expected.is_some(),
                "has_scheme_ascii_case({url:?}, {scheme:?})"
            );
        }

        // Reject mismatched schemes, missing `://`, invalid schemes, and
        // multi-byte UTF-8 prefixes that cross the expected byte offset.
        for (url, scheme) in [
            ("http://example.com", "https"),
            ("https:example.com", "https"),
            ("https:/example.com", "https"),
            ("httpss://example.com", "https"),
            ("https://example.com", ""),
            ("https://example.com", "://"),
            ("https://example.com", "https://://"),
            ("https://example.com", "1https"),
            ("https://example.com", "ht_tps"),
            ("https://example.com", "ht/tps"),
            ("https://example.com", "htéps"),
            ("é://example.com", "https"),
            ("ééé://example.com", "https"),
            ("🚀://example.com", "https"),
            ("🚀🚀://example.com", "https"),
            ("h", "https"),
            ("", "https"),
        ] {
            assert_eq!(
                strip_scheme_ascii_case(url, scheme),
                None,
                "expected None for ({url:?}, {scheme:?})"
            );
            assert!(
                !has_scheme_ascii_case(url, scheme),
                "expected false for ({url:?}, {scheme:?})"
            );
        }
    }

    #[test]
    fn redact_url_credentials_strips_passwords_and_tokens_safely() {
        assert_eq!(
            redact_url_credentials("postgresql://user:secret@host/db"),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            redact_url_credentials("mysql://app:p%40ss@db.internal:3306/hub?ssl-mode=required"),
            "mysql://app:***@db.internal:3306/hub?ssl-mode=required"
        );
        // Unencoded `@` and `:` inside passwords must not leak.
        assert_eq!(
            redact_url_credentials("postgresql://user:p@ss:word@db.internal:5432/hub"),
            "postgresql://user:***@db.internal:5432/hub"
        );
        // Token-only and password-only userinfo collapse to `***`.
        assert_eq!(
            redact_url_credentials("https://ghp_secret_token@github.com/org/repo"),
            "https://***@github.com/org/repo"
        );
        assert_eq!(
            redact_url_credentials("https://:secret@example.com/path"),
            "https://***@example.com/path"
        );
        // Malformed URLs with spaces in host still have credentials stripped.
        assert_eq!(
            redact_url_credentials("postgresql://app:s3cret@bad host:5432/hub"),
            "postgresql://app:***@bad host:5432/hub"
        );
        // Non-credential URLs and non-URLs pass through unchanged.
        assert_eq!(
            redact_url_credentials("postgres://host/db"),
            "postgres://host/db"
        );
        assert_eq!(
            redact_url_credentials("https://example.com/path?email=user@example.com#frag@1"),
            "https://example.com/path?email=user@example.com#frag@1"
        );
        assert_eq!(redact_url_credentials("not a url"), "not a url");
        assert_eq!(redact_url_credentials("sqlite::memory:"), "sqlite::memory:");
        assert_eq!(
            redact_url_credentials("https://@example.com/"),
            "https://@example.com/"
        );
    }

    #[test]
    fn loopback_host_str_predicates_handle_ipv4_bracketed_ipv6_and_localhost() {
        for strict_ip in [
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.254",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "[0:0:0:0:0:0:0:1]",
        ] {
            assert!(
                is_loopback_ip_host_str(strict_ip),
                "expected strict loopback IP: {strict_ip}"
            );
            assert!(
                is_loopback_host_str(strict_ip),
                "expected loopback host: {strict_ip}"
            );
        }

        for localhost_variant in ["localhost", "LOCALHOST", "LocalHost"] {
            assert!(
                !is_loopback_ip_host_str(localhost_variant),
                "strict loopback IP must reject hostname: {localhost_variant}"
            );
            assert!(
                is_loopback_host_str(localhost_variant),
                "loopback host must accept localhost: {localhost_variant}"
            );
        }

        for rejected in [
            "",
            "example.com",
            "sub.localhost",
            "localhost.localdomain",
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::",
            "[127.0.0.1]",
            "127.0.0.1:8080",
            "[::1]:8080",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "fe80::1",
        ] {
            assert!(
                !is_loopback_ip_host_str(rejected),
                "strict loopback IP must reject: {rejected}"
            );
            assert!(
                !is_loopback_host_str(rejected),
                "loopback host must reject: {rejected}"
            );
        }
    }

    #[test]
    fn ipv4_global_predicate_enforces_iana_special_ranges() {
        for allowed in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "198.51.101.1"] {
            let ip: Ipv4Addr = allowed.parse().unwrap();
            assert!(is_global_ipv4(ip), "expected {allowed} to be global");
        }

        for rejected in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = rejected.parse().unwrap();
            assert!(!is_global_ipv4(ip), "expected {rejected} to be rejected");
        }
    }

    #[test]
    fn ipv6_global_predicate_enforces_iana_special_ranges() {
        for allowed in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001:81a::200e",
        ] {
            let ip: Ipv6Addr = allowed.parse().unwrap();
            assert!(is_global_ipv6(ip), "expected {allowed} to be global");
        }

        for rejected in [
            "::",
            "::1",
            "::ffff:1.1.1.1",
            "::ffff:127.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:0101:0101::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            let ip: Ipv6Addr = rejected.parse().unwrap();
            assert!(!is_global_ipv6(ip), "expected {rejected} to be rejected");
        }
    }

    #[test]
    fn unwrapping_global_ip_evaluates_ipv4_mapped_and_blocks_internal_mapped() {
        assert!(is_global_ip_unwrapping_ipv4_mapped(
            "::ffff:1.1.1.1".parse().unwrap()
        ));
        assert!(is_global_ip_unwrapping_ipv4_mapped(
            "::ffff:93.184.216.34".parse().unwrap()
        ));
        assert!(is_global_ip_unwrapping_ipv4_mapped(
            "2606:4700:4700::1111".parse().unwrap()
        ));
        assert!(is_global_ip_unwrapping_ipv4_mapped(
            "8.8.8.8".parse().unwrap()
        ));

        // Strict `is_global_ip` still rejects IPv4-mapped addresses.
        assert!(!is_global_ip("::ffff:1.1.1.1".parse().unwrap()));

        for blocked in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.0.2.1",
            "::ffff:198.18.0.1",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            "::8.8.8.8", // deprecated IPv4-compatible remains rejected
            "2001:db8::1",
            "2002:0808:0808::1",
            "2001::1",
            "fd00:ec2::254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_global_ip_unwrapping_ipv4_mapped(ip),
                "expected {blocked} to be rejected"
            );
        }
    }

    #[test]
    fn metadata_or_link_local_catches_ipv4_ipv6_imds_and_embedded_forms() {
        for blocked in [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.0.1",
            "fe80::1",
            "febf::ffff",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_metadata_or_link_local(ip),
                "expected {blocked} to be classified as metadata/link-local"
            );
        }

        for allowed in [
            "127.0.0.1",
            "10.0.0.1",
            "1.1.1.1",
            "::1",
            "fd00::1",
            "fd00:ec2::253",
            "2606:4700:4700::1111",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_metadata_or_link_local(ip),
                "expected {allowed} not to be metadata/link-local"
            );
        }
    }

    #[test]
    fn parse_content_range_accepts_rfc9110_ranges_and_rejects_malformed() {
        assert_eq!(
            parse_content_range("bytes 0-9/100"),
            Some(ContentRange {
                start: 0,
                end: 9,
                total: Some(100),
            })
        );
        assert_eq!(
            parse_content_range(" bytes 10-19/20 "),
            Some(ContentRange {
                start: 10,
                end: 19,
                total: Some(20),
            })
        );
        assert_eq!(
            parse_content_range("bytes 0-0/1"),
            Some(ContentRange {
                start: 0,
                end: 0,
                total: Some(1),
            })
        );
        assert_eq!(
            parse_content_range("bytes 0-9/*"),
            Some(ContentRange {
                start: 0,
                end: 9,
                total: None,
            })
        );

        for invalid in [
            "",
            "bytes */100",
            "bytes */*",
            "items 0-9/100",
            "BYTES 0-9/100",
            "bytes 10-9/100",
            "bytes 0-100/100",
            "bytes 0-0/0",
            "bytes 00-9/100",
            "bytes 0-09/100",
            "bytes 0-9/0100",
            "bytes +0-9/100",
            "bytes -1-9/100",
            "bytes 0 - 9/100",
            "bytes 0-9/ 100",
            "bytes 0-9/18446744073709551616",
            "bytes 0-9/100 extra",
        ] {
            assert_eq!(
                parse_content_range(invalid),
                None,
                "expected {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn extract_bearer_token_handles_case_whitespace_and_rejects_invalid() {
        assert_eq!(extract_bearer_token("Bearer tok123"), Some("tok123"));
        assert_eq!(extract_bearer_token("bearer tok123"), Some("tok123"));
        assert_eq!(
            extract_bearer_token("BEARER\t  abc.def-1_2/+="),
            Some("abc.def-1_2/+=")
        );
        assert_eq!(
            extract_bearer_token("  Bearer  secret:val  "),
            Some("secret:val")
        );

        for invalid in [
            "",
            "Bearer",
            "Bearer ",
            "Bearer   ",
            "Basic dXNlcjpwYXNz",
            "Bearer2 tok123",
            "Bearer tok extra",
            "Bearer tok\r\nx-injected: 1",
            "Bearer tok\x00",
        ] {
            assert_eq!(
                extract_bearer_token(invalid),
                None,
                "expected {invalid:?} to be rejected"
            );
        }
    }
}
