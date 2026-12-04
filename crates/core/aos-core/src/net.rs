//! Pure-Rust IPv4 and IPv6 global-routability predicates for SSRF guards.
//!
//! These helpers evaluate IANA special-purpose address registries without
//! performing any DNS resolution or socket I/O, so they remain portable across
//! native and WebAssembly targets.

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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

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
