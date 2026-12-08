//! Pure-Rust IPv4/IPv6 global-routability predicates, loopback host checks,
//! and URL string helpers.
//!
//! These helpers evaluate IANA special-purpose address registries and URL
//! strings without performing any DNS resolution, socket I/O, or native URL
//! parsing, so they remain portable across native and WebAssembly targets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Reports whether an IP address is globally routable (not local, private,
/// reserved, documentation, or tunnel-embedded).
#[must_use]
pub fn is_global_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => is_global_ipv6(v6),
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
}
