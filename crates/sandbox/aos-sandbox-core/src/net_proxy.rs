//! Shared host network proxy policy, `SO_MARK` attribution, hostname allowlists,
//! IP/IPv6 SSRF filtering, `CONNECT` + SNI authorization, and monotonic proxy
//! network attenuation.
//!
//! Mirrors `Sandbox.NetProxy`. Every deterministic decision here is verified
//! against the Lean reference model via `formal/sandbox/vectors/net-proxy/`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::addr::is_internet;
use crate::spec::{Allow, Network, Proto, Target};

/// High-bit sentinel distinguishing sandbox-marked TCP sockets from unmarked
/// host traffic (`0x8000_0000`).
pub const SO_MARK_SENTINEL: u32 = 0x8000_0000;

/// Encodes a monotonic `sandbox_id` into its 32-bit `SO_MARK` value.
///
/// Returns `None` if `sandbox_id >= 0x8000_0000` so the high sentinel bit never
/// overflows.
#[must_use]
pub fn encode_so_mark(sandbox_id: u64) -> Option<u32> {
    if sandbox_id < u64::from(SO_MARK_SENTINEL) {
        u32::try_from(sandbox_id)
            .ok()
            .map(|id| SO_MARK_SENTINEL | id)
    } else {
        None
    }
}

/// Decodes a 32-bit `SO_MARK` returned by `getsockopt(SOL_SOCKET, SO_MARK)`.
///
/// Rejects unmarked (`0`) and low-bit-only host sockets by requiring
/// [`SO_MARK_SENTINEL`] to be set.
#[must_use]
pub const fn decode_so_mark(mark: u32) -> Option<u64> {
    if (mark & SO_MARK_SENTINEL) != 0 {
        Some((mark & !SO_MARK_SENTINEL) as u64)
    } else {
        None
    }
}

/// Returns whether `raw` is a syntactically valid DNS hostname (ASCII letters,
/// digits, `-`, and `.`, non-empty, `<= 253` bytes, no leading/trailing/empty
/// labels).
#[must_use]
pub fn valid_hostname(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
    {
        return false;
    }
    if bytes.first() == Some(&b'.') || bytes.last() == Some(&b'.') {
        return false;
    }
    !lower.split('.').any(str::is_empty)
}

/// Hostname allowlist pattern for `HTTP CONNECT` egress.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum HostPattern {
    /// Exact case-insensitive DNS hostname match (e.g. `github.com`).
    Exact(String),
    /// Suffix wildcard match (`*.<suffix>`, matching `<sublabel>.<suffix>`).
    Wildcard(String),
}

fn has_dot_suffix(host: &str, suffix: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let s = format!(".{}", suffix.to_ascii_lowercase());
    h.len() > s.len() && h.ends_with(&s)
}

impl HostPattern {
    /// Parses a CLI/config hostname pattern (`*.suffix` -> [`Self::Wildcard`],
    /// otherwise [`Self::Exact`]), returning `None` if malformed.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let pattern = if let Some(suffix) = raw.strip_prefix("*.") {
            Self::Wildcard(suffix.to_ascii_lowercase())
        } else {
            Self::Exact(raw.to_ascii_lowercase())
        };
        pattern.valid().then_some(pattern)
    }

    /// Returns whether this pattern is syntactically valid.
    #[must_use]
    pub fn valid(&self) -> bool {
        match self {
            Self::Exact(h) => valid_hostname(h),
            Self::Wildcard(s) => valid_hostname(s) && s.contains('.'),
        }
    }

    /// Returns whether `self` matches `host`.
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        if !valid_hostname(host) {
            return false;
        }
        match self {
            Self::Exact(h) => host.eq_ignore_ascii_case(h),
            Self::Wildcard(s) => has_dot_suffix(host, s),
        }
    }

    /// Returns whether every hostname matched by `child` is also matched by `self`.
    #[must_use]
    pub fn within(&self, child: &Self) -> bool {
        match (self, child) {
            (Self::Exact(p), Self::Exact(c)) => p.eq_ignore_ascii_case(c),
            (Self::Wildcard(p), Self::Exact(c)) => has_dot_suffix(c, p),
            (Self::Wildcard(p), Self::Wildcard(c)) => {
                p.eq_ignore_ascii_case(c) || has_dot_suffix(c, p)
            }
            (Self::Exact(_), Self::Wildcard(_)) => false,
        }
    }
}

/// Returns whether `child` hostname allowlist is monotonically attenuated from
/// `parent` (every child pattern lies within at least one parent pattern).
#[must_use]
pub fn host_patterns_attenuated(parent: &[HostPattern], child: &[HostPattern]) -> bool {
    child.iter().all(|c| parent.iter().any(|p| p.within(c)))
}

/// Returns `true` only when `addr` is a publicly routable global unicast IPv6
/// address (`2000::/3`, strictly excluding loopback, unspecified, multicast,
/// link-local `fe80::/10`, ULA `fc00::/7`, deprecated site-local `fec0::/10`,
/// IETF protocol assignments / Teredo / benchmarking / ORCHID `2001::/23`,
/// documentation `2001:db8::/32` and `3fff::/20` (RFC 9637), 6to4 `2002::/16`,
/// `::/96`, `::ffff:0:0/96`, and NAT64 `64:ff9b::/96`).
#[must_use]
pub const fn is_global_unicast_ipv6(addr: Ipv6Addr) -> bool {
    let segs = addr.segments();
    let in_global_unicast = segs[0] >= 0x2000 && segs[0] < 0x4000;
    let is_ietf_2001_23 = segs[0] == 0x2001 && segs[1] < 0x0200;
    let is_doc_rfc3849 = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_6to4 = segs[0] == 0x2002;
    let is_doc_rfc9637 = segs[0] == 0x3fff && segs[1] < 0x1000;
    in_global_unicast && !is_ietf_2001_23 && !is_doc_rfc3849 && !is_6to4 && !is_doc_rfc9637
}

/// Returns `true` when an IPv4 address lies in RFC 6598 Shared Address Space /
/// CGNAT (`100.64.0.0/10`), frequently used for internal VPC/overlay/mesh
/// networks and Alibaba Cloud metadata (`100.100.100.200/32`).
#[must_use]
pub const fn is_ipv4_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0xc0) == 64
}

/// Returns `true` when an IPv4 address lies in a well-known cloud-internal VIP
/// or metadata address range that routes to cloud control-plane / VPC services
/// despite looking like a public or CGNAT IP:
/// - `199.36.153.4/30` (GCP Private Google Access `restricted.googleapis.com`)
/// - `199.36.153.8/30` (GCP Private Google Access `private.googleapis.com`)
/// - `34.126.0.0/18` (GCP Private Service Connect / internal cloud VIPs)
/// - `100.100.100.200/32` (Alibaba Cloud instance metadata service)
#[must_use]
pub const fn is_ipv4_cloud_vip(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    let is_gcp_pga = a == 199 && b == 36 && c == 153 && ((d & 0xfc) == 4 || (d & 0xfc) == 8);
    let is_gcp_psc = a == 34 && b == 126 && (c & 0xc0) == 0;
    let is_alibaba_imds = a == 100 && b == 100 && c == 100 && d == 200;
    is_gcp_pga || is_gcp_psc || is_alibaba_imds
}

/// Returns `true` when an IPv4 address must be unconditionally denied even for
/// an explicit host-configured mirror with `allow_private_ip = true`:
/// - `0.0.0.0/8` (unspecified / "this network")
/// - `127.0.0.0/8` (loopback)
/// - `169.254.0.0/16` (link-local / cloud IMDS)
/// - `224.0.0.0/4` (multicast)
/// - `240.0.0.0/4` (reserved / limited broadcast)
/// - Cloud-internal VIPs and metadata endpoints ([`is_ipv4_cloud_vip`])
#[must_use]
pub const fn is_ipv4_forbidden_for_private_mirror(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224 || is_ipv4_cloud_vip(ip)
}

/// Returns `true` when an IPv4 address lies in a host-local, metadata, CGNAT,
/// cloud-internal VIP, multicast, or reserved range that the host proxy must
/// unconditionally deny even if an explicit `Target::Cidr` allow rule covers it:
/// - `0.0.0.0/8` (unspecified / "this network")
/// - `100.64.0.0/10` (RFC 6598 CGNAT, including `100.100.100.200/32`)
/// - `127.0.0.0/8` (loopback)
/// - `169.254.0.0/16` (link-local / cloud IMDS)
/// - `199.36.153.4/30`, `199.36.153.8/30`, `34.126.0.0/18` (cloud-internal VIPs)
/// - `224.0.0.0/4` (multicast)
/// - `240.0.0.0/4` (reserved / limited broadcast)
#[must_use]
pub const fn is_ipv4_always_forbidden(ip: Ipv4Addr) -> bool {
    is_ipv4_forbidden_for_private_mirror(ip) || is_ipv4_cgnat(ip)
}

/// Returns `true` when an IPv6 address must be unconditionally denied by the
/// host proxy: either an IPv4-mapped address (`::ffff:a.b.c.d`) whose IPv4
/// payload satisfies [`is_ipv4_always_forbidden`], or any non-global-unicast
/// IPv6 address (`!is_global_unicast_ipv6(ip)`).
#[must_use]
pub const fn is_ipv6_always_forbidden(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        let v4 = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        is_ipv4_always_forbidden(v4)
    } else {
        !is_global_unicast_ipv6(ip)
    }
}

fn is_ipv4_allowed(net: &Network, addr: u32, port: u16) -> bool {
    if is_ipv4_always_forbidden(Ipv4Addr::from(addr)) {
        return false;
    }
    net.allow.iter().any(|rule| {
        if !rule.proto.is_none_or(|p| p == Proto::Tcp) {
            return false;
        }
        if !rule.port.is_none_or(|p| p == u32::from(port)) {
            return false;
        }
        match rule.target {
            Target::Internet => is_internet(addr),
            Target::Cidr(cidr) => cidr.contains(addr),
            Target::Sandbox(_) => false,
        }
    })
}

/// Returns whether TCP egress to `(ip, port)` is permitted by `net`.
///
/// Mirrors `Sandbox.NetProxy.isIpAllowed`:
/// - IPv4 addresses matching [`is_ipv4_always_forbidden`] (loopback,
///   unspecified, link-local/IMDS, multicast, reserved/broadcast) are
///   unconditionally denied even under explicit `Target::Cidr` rules.
/// - IPv4 `Target::Internet` rejects all fifteen RFC 6890 [`crate::addr::RESERVED`] ranges.
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unwrapped and checked identically
///   to IPv4 regardless of `allow_ipv6`.
/// - Native IPv6 is permitted only when `allow_ipv6` is `true`, the address is
///   strictly global unicast, and `net` grants `Target::Internet` for TCP on
///   `port`.
/// - `Target::Sandbox(_)` is unconditionally denied on the shared host proxy.
#[must_use]
pub fn is_ip_allowed(net: &Network, ip: IpAddr, port: u16, allow_ipv6: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_allowed(net, u32::from(v4), port),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ipv4_allowed(net, u32::from(mapped), port);
            }
            if !allow_ipv6 || !is_global_unicast_ipv6(v6) {
                return false;
            }
            net.allow.iter().any(|rule| {
                rule.proto.is_none_or(|p| p == Proto::Tcp)
                    && rule.port.is_none_or(|p| p == u32::from(port))
                    && matches!(rule.target, Target::Internet)
            })
        }
    }
}

/// Authorizes a resolved `(ip, port)` for a non-mirror request under `domain`.
///
/// For tainted (`domain != "public"`) sandboxes, unconstrained
/// `Target::Internet` rules are stripped so only explicit `Target::Cidr` rules
/// may authorize egress.
#[must_use]
pub fn authorize_resolved_addr(
    net: &Network,
    domain: &str,
    ip: IpAddr,
    port: u16,
    allow_ipv6: bool,
) -> bool {
    if domain == "public" {
        is_ip_allowed(net, ip, port, allow_ipv6)
    } else {
        let cidr_only = Network {
            dns: net.dns,
            allow: net
                .allow
                .iter()
                .copied()
                .filter(|r| matches!(r.target, Target::Cidr(_)))
                .collect(),
            publish: Vec::new(),
            host_allowlist: net.host_allowlist.clone(),
            proxy_only: net.proxy_only,
        };
        is_ip_allowed(&cidr_only, ip, port, allow_ipv6)
    }
}

/// Returns a strictly offline [`Network`] (no DNS, no allow rules, no publishes).
#[must_use]
pub const fn offline_network() -> Network {
    Network {
        dns: false,
        allow: Vec::new(),
        publish: Vec::new(),
        host_allowlist: Vec::new(),
        proxy_only: false,
    }
}

/// Computes the monotonically attenuated [`Network`] granted to a proxy request
/// or FOD worker under `parent_net` and disclosure `domain`.
///
/// Mirrors `Sandbox.NetProxy.attenuateProxyNetwork`:
/// - Non-eligible requests, disabled network flags, or offline parents always
///   yield [`offline_network`].
/// - Published host ports and `Target::Sandbox(_)` peer rules are stripped.
/// - Unconstrained `Target::Internet` is stripped whenever `domain != "public"`.
#[must_use]
pub fn attenuate_proxy_network(
    parent_net: &Network,
    allow_net: bool,
    is_eligible: bool,
    domain: &str,
) -> Network {
    if !is_eligible || !allow_net || parent_net.is_offline() {
        return offline_network();
    }
    let is_public = domain == "public";
    let filtered: Vec<Allow> = parent_net
        .allow
        .iter()
        .copied()
        .filter(|rule| match rule.target {
            Target::Internet => is_public,
            Target::Cidr(_) => true,
            Target::Sandbox(_) => false,
        })
        .collect();
    if filtered.is_empty() {
        offline_network()
    } else {
        Network {
            dns: parent_net.dns,
            allow: filtered,
            publish: Vec::new(),
            host_allowlist: parent_net.host_allowlist.clone(),
            proxy_only: parent_net.proxy_only,
        }
    }
}

/// Per-sandbox policy governing `HTTP CONNECT` tunnels on `aos-net-proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectPolicy {
    /// Whether `CONNECT` is enabled for this sandbox.
    pub connect_allowed: bool,
    /// Whether observed TLS `ClientHello` SNI must match the `CONNECT` host.
    pub require_sni_match: bool,
    /// Optional hostname allowlist (when non-empty, `host` must match at least one pattern).
    pub hosts: Vec<HostPattern>,
    /// Effective attenuated network policy.
    pub network: Network,
    /// Sandbox disclosure domain (`"public"` or `"private/<name>"`).
    pub domain: String,
    /// Whether tainted domains may use explicit non-`Internet` CIDR rules for `CONNECT`.
    pub allow_tainted_explicit_cidr: bool,
}

/// Authorizes a `CONNECT host:port` request (and optional observed TLS
/// `ClientHello` SNI) against `pol`.
///
/// Mirrors `Sandbox.NetProxy.authorizeConnect`.
#[must_use]
pub fn authorize_connect(
    pol: &ConnectPolicy,
    host: &str,
    port: u16,
    is_ip_literal: bool,
    observed_sni: Option<&str>,
) -> bool {
    let has_cidr = pol
        .network
        .allow
        .iter()
        .any(|r| matches!(r.target, Target::Cidr(_)));
    let sni_ok =
        !pol.require_sni_match || observed_sni.is_some_and(|sni| sni.eq_ignore_ascii_case(host));

    pol.connect_allowed
        && !pol.network.allow.is_empty()
        && port >= 1
        && (is_ip_literal || (valid_hostname(host) && pol.network.dns))
        && (pol.domain == "public" || (pol.allow_tainted_explicit_cidr && has_cidr))
        && (pol.hosts.is_empty() || pol.hosts.iter().any(|p| p.matches(host)))
        && sni_ok
}

/// Supported HTTP schemes for content-addressed fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpScheme {
    /// HTTPS (`https://`).
    Https,
    /// Plain HTTP (`http://`).
    Http,
}

/// Host-level egress mode for content-addressed fetches (pure model enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FetchModeKind {
    /// Domain-scoped CAS hits only (zero network I/O).
    CacheOnly,
    /// Host-pinned content-addressed mirrors by hash (ignores guest URLs).
    MirrorByHash,
    /// CAS -> host mirrors -> attenuated guest URLs.
    AttenuatedNetwork {
        /// Whether `private/*` sandboxes may use explicit CIDR allow rules.
        allow_tainted_explicit_cidr: bool,
    },
}

/// Returns whether a redirect `from -> to` is permitted.
///
/// Downgrading `https -> http` is unconditionally forbidden even when
/// `allow_http` is `true`.
#[must_use]
pub const fn redirect_scheme_allowed(from: HttpScheme, to: HttpScheme, allow_http: bool) -> bool {
    match (from, to) {
        (HttpScheme::Https, HttpScheme::Https) | (HttpScheme::Http, HttpScheme::Https) => true,
        (HttpScheme::Https, HttpScheme::Http) => false,
        (HttpScheme::Http, HttpScheme::Http) => allow_http,
    }
}

/// Authorizes a guest-supplied URL hop for content-addressed fetching.
#[must_use]
pub fn authorize_arbitrary_url(
    mode: FetchModeKind,
    allow_fetch_net: bool,
    net: &Network,
    domain: &str,
    is_ip_literal: bool,
) -> bool {
    match mode {
        FetchModeKind::CacheOnly | FetchModeKind::MirrorByHash => false,
        FetchModeKind::AttenuatedNetwork {
            allow_tainted_explicit_cidr,
        } => {
            allow_fetch_net
                && !net.allow.is_empty()
                && (is_ip_literal || net.dns)
                && (domain == "public" || allow_tainted_explicit_cidr)
        }
    }
}

/// Returns the route component used in singleflight deduplication keys.
///
/// Returns `""` in `CacheOnly` and `MirrorByHash` modes so guest URLs never
/// influence coalescing or caching.
#[must_use]
pub fn singleflight_route(mode: FetchModeKind, guest_url: &str) -> &str {
    match mode {
        FetchModeKind::CacheOnly | FetchModeKind::MirrorByHash => "",
        FetchModeKind::AttenuatedNetwork { .. } => guest_url,
    }
}

/// Constructs an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) from an IPv4 address.
#[must_use]
pub const fn ipv4_mapped_v6(v4: Ipv4Addr) -> Ipv6Addr {
    v4.to_ipv6_mapped()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Cidr;

    #[test]
    fn ipv6_global_unicast_excludes_special_and_documentation_prefixes() {
        for forbidden in [
            "2001::1",           // Teredo (2001::/32 inside 2001::/23)
            "2001:2::1",         // Benchmarking (2001:2::/48)
            "2001:10::1",        // ORCHID (2001:10::/28)
            "2001:20::1",        // ORCHIDv2 (2001:20::/28)
            "2001:1ff:ffff::1",  // End of 2001::/23
            "2001:db8::1",       // Documentation RFC 3849
            "2002:7f00:0001::1", // 6to4 embedding 127.0.0.1 (2002::/16)
            "3fff::1",           // Documentation RFC 9637 (3fff::/20)
            "3fff:0fff:ffff::1", // End of 3fff::/20
            "::1",               // Loopback
            "fc00::1",           // ULA
            "fe80::1",           // Link-local
            "ff02::1",           // Multicast
            "64:ff9b::7f00:1",   // NAT64
        ] {
            let v6: Ipv6Addr = forbidden.parse().unwrap();
            assert!(
                !is_global_unicast_ipv6(v6),
                "expected {forbidden} to be rejected as non-global unicast"
            );
            assert!(
                is_ipv6_always_forbidden(v6),
                "expected {forbidden} to be always forbidden"
            );
        }

        for allowed in [
            "2001:200::1",          // First block after 2001::/23
            "2001:4860:4860::8888", // Google public DNS
            "2606:2800:220:1::1",   // Public global unicast
            "3fff:1000::1",         // First block after 3fff::/20
        ] {
            let v6: Ipv6Addr = allowed.parse().unwrap();
            assert!(
                is_global_unicast_ipv6(v6),
                "expected {allowed} to be global unicast"
            );
            assert!(!is_ipv6_always_forbidden(v6));
        }

        // IPv4-mapped IPv6 defers to IPv4 always-forbidden rules.
        assert!(is_ipv6_always_forbidden(ipv4_mapped_v6(Ipv4Addr::new(
            127, 0, 0, 1
        ))));
        assert!(is_ipv6_always_forbidden(ipv4_mapped_v6(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(!is_ipv6_always_forbidden(ipv4_mapped_v6(Ipv4Addr::new(
            93, 184, 216, 34
        ))));
        assert!(!is_ipv6_always_forbidden(ipv4_mapped_v6(Ipv4Addr::new(
            10, 50, 0, 5
        ))));
    }

    #[test]
    fn always_forbidden_ipv4_denied_even_with_explicit_cidr() {
        let wide_cidr_net = Network {
            dns: true,
            allow: vec![Allow {
                target: Target::Cidr(Cidr { base: 0, bits: 0 }),
                port: Some(443),
                proto: Some(Proto::Tcp),
            }],
            publish: Vec::new(),
            host_allowlist: Vec::new(),
            proxy_only: false,
        };

        for forbidden in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 250),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert!(is_ipv4_always_forbidden(forbidden));
            assert!(
                !is_ip_allowed(&wide_cidr_net, IpAddr::V4(forbidden), 443, false),
                "expected {forbidden} to be denied even under 0.0.0.0/0 CIDR"
            );
            assert!(
                !is_ip_allowed(
                    &wide_cidr_net,
                    IpAddr::V6(ipv4_mapped_v6(forbidden)),
                    443,
                    true
                ),
                "expected ::ffff:{forbidden} to be denied even under 0.0.0.0/0 CIDR"
            );
        }

        // Explicit private/test CIDR targets outside the always-forbidden set remain allowed.
        for allowed in [
            Ipv4Addr::new(10, 50, 0, 5),
            Ipv4Addr::new(192, 0, 2, 20),
            Ipv4Addr::new(93, 184, 216, 34),
        ] {
            assert!(!is_ipv4_always_forbidden(allowed));
            assert!(is_ip_allowed(
                &wide_cidr_net,
                IpAddr::V4(allowed),
                443,
                false
            ));
        }
    }
}
