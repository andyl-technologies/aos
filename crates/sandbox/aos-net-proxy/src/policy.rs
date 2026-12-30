//! Egress policy engine, URL/redirect/digest parsing, and [`EgressAuthorizer`].
//!
//! Delegates all core IPv4/IPv4-mapped-IPv6/IPv6, `SO_MARK`, hostname-allowlist,
//! `CONNECT`+SNI, and monotonic network attenuation decisions directly to the
//! Lean-verified functions in [`aos_sandbox_core::net_proxy`].

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aos_sandbox_core::addr::Cidr;
use aos_sandbox_core::net_proxy::{is_ipv4_forbidden_for_private_mirror, is_ipv6_always_forbidden};
use aos_sandbox_core::spec::{Allow, Network, Proto, Target, valid_terrane_domain};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use url::Url;

pub use aos_sandbox_core::net_proxy::{
    ConnectPolicy, FetchModeKind, HostPattern, HttpScheme, SO_MARK_SENTINEL,
    attenuate_proxy_network, authorize_arbitrary_url as core_authorize_arbitrary_url,
    authorize_connect as core_authorize_connect,
    authorize_resolved_addr as core_authorize_resolved_addr, decode_so_mark, encode_so_mark,
    host_patterns_attenuated, is_global_unicast_ipv6, is_ip_allowed, offline_network,
    redirect_scheme_allowed, singleflight_route, valid_hostname,
};

use super::traits::{EgressClass, FetchDigest, FetchHashAlg, ProxyError};

/// Default maximum length in bytes accepted for a guest-supplied URL.
pub const DEFAULT_MAX_URL_LEN: usize = 2048;

/// Default IPv4 sandbox subnet (`10.200.0.0/16`) unconditionally denied as an
/// outbound proxy destination even when covered by an explicit `Target::Cidr`.
pub const DEFAULT_SANDBOX_SUBNET: Cidr = Cidr {
    base: 0x0ac8_0000,
    bits: 16,
};

/// Default DNS suffixes denied for guest-supplied `CONNECT` and fetch URLs
/// (for example cloud VPC metadata and private service names like
/// `metadata.google.internal`). Host-pinned [`MirrorEndpoint`]s are exempt.
pub const DEFAULT_DENIED_HOST_SUFFIXES: [&str; 1] = [".internal"];

const PROC_LOCAL_IP_REFRESH_TTL: Duration = Duration::from_secs(2);

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their canonical IPv4 form.
#[must_use]
pub const fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Computes the canonical [`EgressClass`] for a disclosure `domain`
/// (`"public"` -> [`EgressClass::PublicInternet`], otherwise
/// [`EgressClass::PrivateDomain`] keyed by a 16-hex BLAKE3 tag).
#[must_use]
pub fn egress_class_for_domain(domain: &str) -> EgressClass {
    if domain == "public" {
        EgressClass::PublicInternet
    } else {
        let tag = hex::encode(blake3::hash(domain.as_bytes()).as_bytes());
        EgressClass::PrivateDomain {
            domain_tag: tag[..16].to_string(),
        }
    }
}

fn format_origin(scheme: &str, host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.contains(':') {
        format!("{scheme}://[{bare}]:{port}")
    } else {
        format!("{scheme}://{bare}:{port}")
    }
}

/// Host-administrator-configured content-addressed mirror endpoint.
///
/// When fetching through a mirror, guest URLs are ignored completely and the
/// proxy requests `<base_url>/by-hash/<alg>/<hex_digest>`, eliminating URL
/// exfiltration and SSRF even for `private/*` tainted sandboxes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorEndpoint {
    /// Base URL without trailing slash (for example `"https://mirror.aos.invalid/cas"`).
    pub base_url: String,
    /// Whether non-internet (such as RFC1918) mirror IPs are explicitly
    /// permitted by host administration for this pinned mirror endpoint.
    #[serde(default)]
    pub allow_private_ip: bool,
}

impl MirrorEndpoint {
    /// Constructs a public internet mirror endpoint (`allow_private_ip = false`).
    #[must_use]
    pub fn public(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            allow_private_ip: false,
        }
    }

    /// Constructs a host-pinned private-network mirror endpoint (`allow_private_ip = true`).
    #[must_use]
    pub fn internal(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            allow_private_ip: true,
        }
    }

    /// Formats the content-addressed URL `<base>/by-hash/<alg>/<hex_digest>`.
    #[must_use]
    pub fn by_hash_url(&self, alg: FetchHashAlg, digest_hex: &str) -> String {
        format!("{}/by-hash/{}/{}", self.base_url, alg.as_str(), digest_hex)
    }

    /// Returns the canonical origin (`scheme://host:port`, with bracketed IPv6
    /// literals) of this mirror for cross-origin redirect auth stripping and
    /// connection-pool isolation.
    #[must_use]
    pub fn origin(&self) -> Option<String> {
        let parsed = Url::parse(&self.base_url).ok()?;
        let host = parsed.host_str()?;
        let port = parsed.port_or_known_default()?;
        Some(format_origin(parsed.scheme(), host, port))
    }

    /// Returns `true` only when `target_url` shares this mirror's exact origin
    /// AND its normalized path stays beneath this mirror's configured base path
    /// prefix (preventing same-origin redirects outside the CAS path from
    /// receiving [`super::traits::MirrorAuthProvider`] credentials).
    #[must_use]
    pub fn url_within_base_path(&self, target_url: &str) -> bool {
        let Ok(base) = Url::parse(&self.base_url) else {
            return false;
        };
        let Ok(target) = Url::parse(target_url) else {
            return false;
        };
        let (Some(b_host), Some(b_port)) = (base.host_str(), base.port_or_known_default()) else {
            return false;
        };
        let (Some(t_host), Some(t_port)) = (target.host_str(), target.port_or_known_default())
        else {
            return false;
        };
        if format_origin(base.scheme(), b_host, b_port)
            != format_origin(target.scheme(), t_host, t_port)
        {
            return false;
        }
        let base_path = base.path().trim_end_matches('/');
        let target_path = target.path();
        if base_path.is_empty() {
            return target_path.starts_with('/');
        }
        target_path == base_path
            || target_path
                .strip_prefix(base_path)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Host-level egress mode configured on the shared `aos-net-proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum FetchEgressMode {
    /// Zero network egress: satisfy fetches strictly from the domain-scoped CAS.
    CacheOnly,
    /// Ignore guest-supplied URLs and fetch exclusively by content hash from
    /// host-pinned [`MirrorEndpoint`]s (safe even for `private/*` sandboxes).
    MirrorByHashOnly {
        /// Ordered list of trusted content-addressed mirrors.
        mirrors: Vec<MirrorEndpoint>,
        /// Whether plain `http://` mirror URLs are permitted (default `false`).
        #[serde(default)]
        allow_http: bool,
        /// Whether global unicast IPv6 mirror addresses are permitted (default `false`).
        #[serde(default)]
        allow_ipv6: bool,
    },
    /// Try CAS by hash, then host-pinned mirrors by hash, then fall back to
    /// guest-supplied URLs strictly within the caller's attenuated [`Network`]
    /// and taint rules.
    AttenuatedNetwork {
        /// Optional mirrors queried by content hash before touching guest URLs.
        #[serde(default)]
        mirrors: Vec<MirrorEndpoint>,
        /// Whether plain `http://` URLs are permitted (default `false`, HTTPS only).
        #[serde(default)]
        allow_http: bool,
        /// Whether global unicast IPv6 addresses are permitted (default `false`).
        #[serde(default)]
        allow_ipv6: bool,
        /// Whether `private/*` sandboxes may fetch arbitrary URLs over explicit
        /// non-`Internet` CIDR allow rules.
        #[serde(default)]
        allow_tainted_explicit_cidr: bool,
        /// Maximum guest-supplied URL length in bytes.
        #[serde(default = "default_max_url_len")]
        max_url_len: usize,
    },
}

const fn default_max_url_len() -> usize {
    DEFAULT_MAX_URL_LEN
}

impl Default for FetchEgressMode {
    fn default() -> Self {
        Self::CacheOnly
    }
}

impl FetchEgressMode {
    /// Returns the pure model [`FetchModeKind`] corresponding to this mode.
    #[must_use]
    pub const fn kind(&self) -> FetchModeKind {
        match self {
            Self::CacheOnly => FetchModeKind::CacheOnly,
            Self::MirrorByHashOnly { .. } => FetchModeKind::MirrorByHash,
            Self::AttenuatedNetwork {
                allow_tainted_explicit_cidr,
                ..
            } => FetchModeKind::AttenuatedNetwork {
                allow_tainted_explicit_cidr: *allow_tainted_explicit_cidr,
            },
        }
    }

    /// Returns whether plain `http://` is permitted by this mode.
    #[must_use]
    pub const fn allow_http(&self) -> bool {
        match self {
            Self::CacheOnly => false,
            Self::MirrorByHashOnly { allow_http, .. }
            | Self::AttenuatedNetwork { allow_http, .. } => *allow_http,
        }
    }

    /// Returns whether global unicast IPv6 addresses are permitted by this mode.
    #[must_use]
    pub const fn allow_ipv6(&self) -> bool {
        match self {
            Self::CacheOnly => false,
            Self::MirrorByHashOnly { allow_ipv6, .. }
            | Self::AttenuatedNetwork { allow_ipv6, .. } => *allow_ipv6,
        }
    }

    /// Returns the configured host-pinned mirrors for by-hash resolution.
    #[must_use]
    pub fn mirrors(&self) -> &[MirrorEndpoint] {
        match self {
            Self::CacheOnly => &[],
            Self::MirrorByHashOnly { mirrors, .. } | Self::AttenuatedNetwork { mirrors, .. } => {
                mirrors
            }
        }
    }

    /// Returns the maximum allowed guest URL length in bytes.
    #[must_use]
    pub const fn max_url_len(&self) -> usize {
        match self {
            Self::AttenuatedNetwork { max_url_len, .. } => *max_url_len,
            Self::CacheOnly | Self::MirrorByHashOnly { .. } => DEFAULT_MAX_URL_LEN,
        }
    }
}

/// Live per-sandbox policy record pushed from `aos-sandboxd` to `aos-net-proxy`
/// over `/run/aos-net-proxy/admin.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxProxyPolicy {
    /// Monotonic sandbox numeric identifier.
    pub sandbox_id: u64,
    /// Upper-bound Terrane disclosure domain (`"public"` or `"private/<name>"`).
    pub disclosure_domain: String,
    /// Attenuated sandbox [`Network`] policy.
    pub network: Network,
    /// Optional hostname allowlist restricting `HTTP CONNECT` and plain HTTP hosts.
    pub host_allowlist: Vec<HostPattern>,
    /// Whether `HTTP CONNECT` tunneling is enabled for this sandbox.
    pub connect_allowed: bool,
    /// Whether observed TLS `ClientHello` SNI must match the `CONNECT` host.
    pub require_sni_match: bool,
    /// Whether live content-addressed fetches are enabled for this sandbox.
    pub allow_fetch_network: bool,
    /// Optional assigned sandbox IPv4 address verified against the accepted TCP
    /// peer address in [`super::ConnectProxy`].
    pub assigned_ip: Option<Ipv4Addr>,
}

impl SandboxProxyPolicy {
    /// Converts this policy into a [`ConnectPolicy`] for `aos-sandbox-core`.
    #[must_use]
    pub fn to_connect_policy(&self, allow_tainted_explicit_cidr: bool) -> ConnectPolicy {
        ConnectPolicy {
            connect_allowed: self.connect_allowed,
            require_sni_match: self.require_sni_match,
            hosts: self.host_allowlist.clone(),
            network: self.network.clone(),
            domain: self.disclosure_domain.clone(),
            allow_tainted_explicit_cidr,
        }
    }

    /// Converts this policy into a [`FetchRequestContext`].
    #[must_use]
    pub fn to_fetch_context(&self) -> FetchRequestContext {
        FetchRequestContext {
            sandbox_id: Some(self.sandbox_id),
            disclosure_domain: self.disclosure_domain.clone(),
            network: self.network.clone(),
            allow_fetch_network: self.allow_fetch_network,
        }
    }
}

/// Broker-attested security context for one content-addressed fetch request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequestContext {
    /// Numeric ID of the requesting sandbox (`None` for host-level calls).
    pub sandbox_id: Option<u64>,
    /// Upper-bound Terrane disclosure domain (`"public"` or `"private/<name>"`).
    pub disclosure_domain: String,
    /// Effective attenuated [`Network`] policy of the requesting sandbox.
    pub network: Network,
    /// Whether live upstream fetches are permitted on CAS miss.
    pub allow_fetch_network: bool,
}

impl FetchRequestContext {
    /// Creates an offline context for `disclosure_domain` with zero network egress.
    #[must_use]
    pub fn offline(sandbox_id: Option<u64>, disclosure_domain: impl Into<String>) -> Self {
        Self {
            sandbox_id,
            disclosure_domain: disclosure_domain.into(),
            network: offline_network(),
            allow_fetch_network: false,
        }
    }

    /// Returns `true` when this context belongs to the `"public"` domain.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.disclosure_domain == "public"
    }
}

/// Validated single-hop HTTP(S) target parsed from a raw URL or redirect `Location`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTarget {
    /// Normalized URL string.
    pub url: String,
    /// Validated scheme (`Https` or `Http`).
    pub scheme: HttpScheme,
    /// Normalized host string (without IPv6 brackets).
    pub host: String,
    /// Resolved TCP port (`443` for `https`, `80` for `http`, or explicit port).
    pub port: u16,
    /// Literal IP address when `host` is an IP literal rather than a DNS name.
    pub literal_ip: Option<IpAddr>,
    /// Canonical origin string (`scheme://host:port`).
    pub origin: String,
}

/// Validates a Terrane disclosure domain string (`"public"` or `"private/<name>"`).
///
/// # Errors
/// Returns [`ProxyError::PolicyDenied`] when `domain` is malformed.
pub fn validate_domain(domain: &str) -> Result<(), ProxyError> {
    if valid_terrane_domain(domain) {
        Ok(())
    } else {
        Err(ProxyError::PolicyDenied {
            reason: format!("invalid disclosure domain `{domain}`"),
        })
    }
}

/// Parses and validates a raw HTTP(S) URL against scheme, credential, length,
/// and control-character hygiene rules.
///
/// # Errors
/// Returns [`ProxyError::PolicyDenied`] on invalid syntax, length overflow,
/// embedded credentials, control characters, or disallowed scheme.
pub fn parse_target_url(
    raw: &str,
    allow_http: bool,
    max_url_len: usize,
) -> Result<ParsedTarget, ProxyError> {
    if raw.is_empty() || raw.len() > max_url_len {
        return Err(ProxyError::PolicyDenied {
            reason: format!("URL length {} outside 1..={max_url_len}", raw.len()),
        });
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProxyError::PolicyDenied {
            reason: "URL contains ASCII control characters".to_string(),
        });
    }

    let parsed = Url::parse(raw).map_err(|err| ProxyError::PolicyDenied {
        reason: format!("invalid URL: {err}"),
    })?;
    validate_parsed_url(&parsed, allow_http)
}

/// Resolves a redirect `Location` header relative to `current` while enforcing
/// [`redirect_scheme_allowed`] (no `https -> http` downgrade) and full URL hygiene.
///
/// # Errors
/// Returns [`ProxyError::RedirectDowngrade`] on `https -> http` downgrade, or
/// [`ProxyError::PolicyDenied`] on malformed or oversized redirect targets.
pub fn resolve_redirect_url(
    current: &ParsedTarget,
    location: &str,
    allow_http: bool,
    max_url_len: usize,
) -> Result<ParsedTarget, ProxyError> {
    if location.is_empty() || location.len() > max_url_len {
        return Err(ProxyError::PolicyDenied {
            reason: "redirect Location empty or exceeds length limit".to_string(),
        });
    }
    if location.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProxyError::PolicyDenied {
            reason: "redirect Location contains control characters".to_string(),
        });
    }

    let base = Url::parse(&current.url).map_err(|err| ProxyError::PolicyDenied {
        reason: format!("invalid current URL: {err}"),
    })?;
    let next = base
        .join(location)
        .map_err(|err| ProxyError::PolicyDenied {
            reason: format!("invalid redirect Location: {err}"),
        })?;

    let next_scheme = match next.scheme() {
        "https" => HttpScheme::Https,
        "http" => HttpScheme::Http,
        other => {
            return Err(ProxyError::PolicyDenied {
                reason: format!("disallowed redirect scheme `{other}`"),
            });
        }
    };

    if !redirect_scheme_allowed(current.scheme, next_scheme, allow_http) {
        if current.scheme == HttpScheme::Https && next_scheme == HttpScheme::Http {
            return Err(ProxyError::RedirectDowngrade {
                from: "https".to_string(),
                to: "http".to_string(),
            });
        }
        return Err(ProxyError::PolicyDenied {
            reason: format!("disallowed redirect scheme `{}`", next.scheme()),
        });
    }

    if next.as_str().len() > max_url_len {
        return Err(ProxyError::PolicyDenied {
            reason: "resolved redirect URL exceeds length limit".to_string(),
        });
    }

    validate_parsed_url(&next, allow_http)
}

fn validate_parsed_url(parsed: &Url, allow_http: bool) -> Result<ParsedTarget, ProxyError> {
    let scheme = match parsed.scheme() {
        "https" => HttpScheme::Https,
        "http" if allow_http => HttpScheme::Http,
        other => {
            return Err(ProxyError::PolicyDenied {
                reason: format!("disallowed URL scheme `{other}`"),
            });
        }
    };

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProxyError::PolicyDenied {
            reason: "embedded URL credentials are forbidden".to_string(),
        });
    }

    let Some(host_str) = parsed.host_str() else {
        return Err(ProxyError::PolicyDenied {
            reason: "URL is missing a host".to_string(),
        });
    };
    let host_trimmed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if host_trimmed.is_empty() {
        return Err(ProxyError::PolicyDenied {
            reason: "URL host is empty".to_string(),
        });
    }

    let Some(port) = parsed.port_or_known_default() else {
        return Err(ProxyError::PolicyDenied {
            reason: "URL port could not be determined".to_string(),
        });
    };
    let literal_ip = host_trimmed.parse::<IpAddr>().ok();
    let origin = format_origin(parsed.scheme(), host_trimmed, port);

    Ok(ParsedTarget {
        url: parsed.as_str().to_string(),
        scheme,
        host: host_trimmed.to_string(),
        port,
        literal_ip,
        origin,
    })
}

/// Parses an expected cryptographic digest for `alg` formatted as lowercase hex,
/// Nix base-32, `<alg>:<hex|nixbase32>`, or SRI `<alg>-<base64>`.
///
/// # Errors
/// Returns [`ProxyError::InvalidExpectedDigest`] when `raw` cannot be decoded
/// to the exact digest length (`32` bytes for SHA-256/BLAKE3, `64` bytes for SHA-512).
pub fn parse_expected_digest(alg: FetchHashAlg, raw: &str) -> Result<FetchDigest, ProxyError> {
    let expected_len = match alg {
        FetchHashAlg::Sha256 | FetchHashAlg::Blake3 => 32usize,
        FetchHashAlg::Sha512 => 64usize,
    };
    let err = || ProxyError::InvalidExpectedDigest {
        alg: alg.as_str().to_string(),
        expected: raw.to_string(),
    };

    let sri_prefix = format!("{}-", alg.as_str());
    let colon_prefix = format!("{}:", alg.as_str());
    let decoded = if let Some(b64) = raw.strip_prefix(&sri_prefix) {
        BASE64_STANDARD.decode(b64).map_err(|_| err())?
    } else {
        let body = raw.strip_prefix(&colon_prefix).unwrap_or(raw);
        if body.len() == expected_len * 2 && body.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(body).map_err(|_| err())?
        } else {
            decode_nix_base32(body, expected_len).ok_or_else(err)?
        }
    };

    match alg {
        FetchHashAlg::Sha256 => <[u8; 32]>::try_from(decoded)
            .map(FetchDigest::Sha256)
            .map_err(|_| err()),
        FetchHashAlg::Sha512 => <[u8; 64]>::try_from(decoded)
            .map(FetchDigest::Sha512)
            .map_err(|_| err()),
        FetchHashAlg::Blake3 => <[u8; 32]>::try_from(decoded)
            .map(FetchDigest::Blake3)
            .map_err(|_| err()),
    }
}

/// Parses an SRI integrity string (`sha256-<b64>`, `sha512-<b64>`, or
/// `blake3-<b64>`) such as Bazel `RemoteAsset/FetchBlob`'s `checksum.sri`
/// qualifier.
///
/// # Errors
/// Returns [`ProxyError::InvalidExpectedDigest`] if the prefix or base64 payload
/// is unsupported or malformed.
pub fn parse_sri_digest(sri: &str) -> Result<FetchDigest, ProxyError> {
    let Some((alg_str, _)) = sri.split_once('-') else {
        return Err(ProxyError::InvalidExpectedDigest {
            alg: "sri".to_string(),
            expected: sri.to_string(),
        });
    };
    let Some(alg) = FetchHashAlg::parse(alg_str) else {
        return Err(ProxyError::InvalidExpectedDigest {
            alg: alg_str.to_string(),
            expected: sri.to_string(),
        });
    };
    parse_expected_digest(alg, sri)
}

const NIX_BASE32_CHARS: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

fn decode_nix_base32(input: &str, out_len: usize) -> Option<Vec<u8>> {
    let expected_chars = (out_len * 8).div_ceil(5);
    if input.len() != expected_chars {
        return None;
    }
    let mut out = vec![0u8; out_len];
    let bytes = input.as_bytes();
    for (n, &ch) in bytes.iter().rev().enumerate() {
        let digit = NIX_BASE32_CHARS.iter().position(|&c| c == ch)? as u16;
        let bit_pos = n * 5;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        if byte_idx >= out_len {
            if digit != 0 {
                return None;
            }
            continue;
        }
        out[byte_idx] |= (digit << bit_off) as u8;
        let overflow = digit >> (8 - bit_off);
        if byte_idx + 1 < out_len {
            out[byte_idx + 1] |= overflow as u8;
        } else if overflow != 0 {
            return None;
        }
    }
    Some(out)
}

/// Computes a deterministic BLAKE3 fingerprint of `(ctx.disclosure_domain,
/// ctx.allow_fetch_network, ctx.network, mode)` used to partition singleflight
/// coalescing keys across tenants with different policies.
#[must_use]
pub fn policy_fingerprint(ctx: &FetchRequestContext, mode: &FetchEgressMode) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aos-net-proxy-policy-v1\0");
    hasher.update(ctx.disclosure_domain.as_bytes());
    hasher.update(&[
        0u8,
        u8::from(ctx.allow_fetch_network),
        u8::from(ctx.network.dns),
    ]);

    for rule in &ctx.network.allow {
        match rule.target {
            Target::Internet => {
                hasher.update(b"I");
            }
            Target::Cidr(c) => {
                hasher.update(b"C");
                hasher.update(&c.base.to_be_bytes());
                hasher.update(&[c.bits]);
            }
            Target::Sandbox(id) => {
                hasher.update(b"S");
                hasher.update(&id.to_be_bytes());
            }
        }
        hasher.update(&rule.port.unwrap_or(0).to_be_bytes());
        hasher.update(&[match rule.proto {
            None => 0,
            Some(Proto::Tcp) => 1,
            Some(Proto::Udp) => 2,
        }]);
    }

    match mode {
        FetchEgressMode::CacheOnly => {
            hasher.update(b"M:cache");
        }
        FetchEgressMode::MirrorByHashOnly {
            mirrors,
            allow_http,
            allow_ipv6,
        } => {
            hasher.update(b"M:mirror");
            hasher.update(&[u8::from(*allow_http), u8::from(*allow_ipv6)]);
            for m in mirrors {
                hasher.update(m.base_url.as_bytes());
                hasher.update(&[0, u8::from(m.allow_private_ip)]);
            }
        }
        FetchEgressMode::AttenuatedNetwork {
            mirrors,
            allow_http,
            allow_ipv6,
            allow_tainted_explicit_cidr,
            max_url_len,
        } => {
            hasher.update(b"M:attenuated");
            hasher.update(&[
                u8::from(*allow_http),
                u8::from(*allow_ipv6),
                u8::from(*allow_tainted_explicit_cidr),
            ]);
            hasher.update(&(*max_url_len as u64).to_be_bytes());
            for m in mirrors {
                hasher.update(m.base_url.as_bytes());
                hasher.update(&[0, u8::from(m.allow_private_ip)]);
            }
        }
    }

    *hasher.finalize().as_bytes()
}

/// Pluggable egress authorization boundary evaluated by `aos-net-proxy` before
/// every `CONNECT` tunnel, DNS lookup, redirect hop, and pinned socket connect.
pub trait EgressAuthorizer: Send + Sync {
    /// Checks whether `policy` permits an `HTTP CONNECT host:port` request
    /// (with optional observed TLS `ClientHello` SNI).
    ///
    /// # Errors
    /// Returns [`ProxyError::PolicyDenied`] when `CONNECT` is disabled, host
    /// or SNI fails validation, DNS is disabled for hostnames, or taint rules
    /// forbid the request.
    fn authorize_connect(
        &self,
        policy: &SandboxProxyPolicy,
        mode: &FetchEgressMode,
        host: &str,
        port: u16,
        is_ip_literal: bool,
        observed_sni: Option<&str>,
    ) -> Result<(), ProxyError>;

    /// Checks whether `ctx` is permitted to fetch a guest-supplied `target` URL.
    ///
    /// # Errors
    /// Returns [`ProxyError::PolicyDenied`] if egress, DNS, or taint policy
    /// forbids fetching `target`.
    fn authorize_arbitrary_url(
        &self,
        ctx: &FetchRequestContext,
        mode: &FetchEgressMode,
        target: &ParsedTarget,
    ) -> Result<(), ProxyError>;

    /// Checks whether connecting to a resolved `addr` is permitted.
    ///
    /// # Errors
    /// Returns [`ProxyError::PolicyDenied`] if `addr` violates reserved-IP,
    /// CIDR, port, or IPv6 rules.
    fn authorize_resolved_addr(
        &self,
        ctx: &FetchRequestContext,
        mode: &FetchEgressMode,
        addr: SocketAddr,
        mirror: Option<&MirrorEndpoint>,
    ) -> Result<(), ProxyError>;
}

#[derive(Debug)]
struct CachedProcLocalIps {
    refreshed_at: Instant,
    ips: BTreeSet<IpAddr>,
}

/// Default [`EgressAuthorizer`] implementing the Lean-verified rules in
/// [`aos_sandbox_core::net_proxy`] plus host-side defense-in-depth against
/// sandbox-subnet, cloud-VPC, local-interface, and denied-suffix SSRF.
#[derive(Debug)]
pub struct SandboxNetworkAuthorizer {
    sandbox_subnet: Option<Cidr>,
    static_local_ips: BTreeSet<IpAddr>,
    refresh_proc_local_ips: bool,
    proc_cache: Mutex<Option<CachedProcLocalIps>>,
    denied_cidrs: Vec<Cidr>,
    denied_host_suffixes: Vec<String>,
    #[cfg(test)]
    allow_loopback_for_tests: bool,
}

impl Default for SandboxNetworkAuthorizer {
    fn default() -> Self {
        Self::new()
    }
}

fn default_denied_host_suffixes() -> Vec<String> {
    DEFAULT_DENIED_HOST_SUFFIXES
        .iter()
        .map(|s| normalize_denied_suffix(s))
        .collect()
}

fn normalize_denied_suffix(raw: &str) -> String {
    let lower = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.starts_with('.') {
        lower
    } else {
        format!(".{lower}")
    }
}

impl SandboxNetworkAuthorizer {
    /// Creates a deterministic [`SandboxNetworkAuthorizer`] blocking the default
    /// sandbox subnet (`10.200.0.0/16`) and default denied host suffixes
    /// ([`DEFAULT_DENIED_HOST_SUFFIXES`]) without probing live host interfaces.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sandbox_subnet: Some(DEFAULT_SANDBOX_SUBNET),
            static_local_ips: BTreeSet::new(),
            refresh_proc_local_ips: false,
            proc_cache: Mutex::new(None),
            denied_cidrs: Vec::new(),
            denied_host_suffixes: default_denied_host_suffixes(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }

    /// Creates a production [`SandboxNetworkAuthorizer`] blocking `sandbox_subnet`
    /// (defaulting to [`DEFAULT_SANDBOX_SUBNET`]), [`DEFAULT_DENIED_HOST_SUFFIXES`],
    /// and every local host interface IP collected at startup via `getifaddrs(3)`
    /// (when permitted) plus `/proc/net/fib_trie` and `/proc/net/if_inet6`
    /// (refreshed periodically without invoking netlink/bind syscalls under seccomp).
    #[must_use]
    pub fn from_host(sandbox_subnet: Option<Cidr>) -> Self {
        let initial_ips = collect_local_interface_ips();
        Self {
            sandbox_subnet: Some(sandbox_subnet.unwrap_or(DEFAULT_SANDBOX_SUBNET)),
            static_local_ips: initial_ips.clone(),
            refresh_proc_local_ips: true,
            proc_cache: Mutex::new(Some(CachedProcLocalIps {
                refreshed_at: Instant::now(),
                ips: initial_ips,
            })),
            denied_cidrs: Vec::new(),
            denied_host_suffixes: default_denied_host_suffixes(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }

    /// Creates a deterministic [`SandboxNetworkAuthorizer`] with an explicit
    /// `sandbox_subnet` and explicit local host interface IP set (useful for
    /// unit tests independent of the build host's NIC addresses).
    #[must_use]
    pub fn with_local_ips(
        sandbox_subnet: Option<Cidr>,
        local_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        let static_local_ips = local_ips.into_iter().map(canonical_ip).collect();
        Self {
            sandbox_subnet,
            static_local_ips,
            refresh_proc_local_ips: false,
            proc_cache: Mutex::new(None),
            denied_cidrs: Vec::new(),
            denied_host_suffixes: default_denied_host_suffixes(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }

    /// Configures additional operator-specified IPv4 CIDRs that are
    /// unconditionally denied for every outbound connection.
    #[must_use]
    pub fn with_denied_cidrs(mut self, cidrs: impl IntoIterator<Item = Cidr>) -> Self {
        self.denied_cidrs = cidrs.into_iter().collect();
        self
    }

    /// Configures operator-specified DNS hostname suffixes (for example
    /// `".internal"`, `".corp.local"`) denied for guest-supplied `CONNECT` and
    /// arbitrary URL fetches.
    #[must_use]
    pub fn with_denied_host_suffixes<I, S>(mut self, suffixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.denied_host_suffixes = suffixes
            .into_iter()
            .map(|s| normalize_denied_suffix(s.as_ref()))
            .filter(|s| s.len() > 1)
            .collect();
        self
    }

    /// Test-only escape hatch permitting loopback addresses for local mock
    /// mirror servers. Never compiled into production binaries.
    #[cfg(test)]
    #[must_use]
    pub const fn with_allow_loopback_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback_for_tests = allow;
        self
    }

    fn is_in_denied_cidr(&self, ip: IpAddr) -> bool {
        matches!(
            canonical_ip(ip),
            IpAddr::V4(v4) if self.denied_cidrs.iter().any(|c| c.contains(u32::from(v4)))
        )
    }

    fn is_denied_host_suffix(&self, host: &str) -> bool {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        self.denied_host_suffixes.iter().any(|suffix| {
            let bare = suffix.trim_start_matches('.');
            lower == bare || lower.ends_with(suffix)
        })
    }

    fn is_in_sandbox_subnet(&self, ip: IpAddr) -> bool {
        matches!(
            (self.sandbox_subnet, canonical_ip(ip)),
            (Some(subnet), IpAddr::V4(v4)) if subnet.contains(u32::from(v4))
        )
    }

    fn is_local_interface_ip(&self, ip: IpAddr) -> bool {
        let canon = canonical_ip(ip);
        if self.static_local_ips.contains(&canon) {
            return true;
        }
        if !self.refresh_proc_local_ips {
            return false;
        }
        if let Ok(mut guard) = self.proc_cache.lock() {
            let needs_refresh = guard
                .as_ref()
                .is_none_or(|c| c.refreshed_at.elapsed() >= PROC_LOCAL_IP_REFRESH_TTL);
            if needs_refresh {
                let ips = collect_proc_net_local_ips();
                *guard = Some(CachedProcLocalIps {
                    refreshed_at: Instant::now(),
                    ips,
                });
            }
            if let Some(cache) = guard.as_ref() {
                return cache.ips.contains(&canon);
            }
        }
        false
    }

    #[cfg(test)]
    fn loopback_allowed_for_test(&self, ip: IpAddr) -> bool {
        self.allow_loopback_for_tests && canonical_ip(ip).is_loopback()
    }

    #[cfg(not(test))]
    const fn loopback_allowed_for_test(&self, _ip: IpAddr) -> bool {
        false
    }
}

/// Collects local host interface IPs from `getifaddrs(3)` (if permitted by the
/// sandbox/systemd address-family policy) merged with `/proc/net/fib_trie` and
/// `/proc/net/if_inet6`.
#[must_use]
pub fn collect_local_interface_ips() -> BTreeSet<IpAddr> {
    let mut ips = collect_getifaddrs();
    ips.extend(collect_proc_net_local_ips());
    ips
}

fn collect_getifaddrs() -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `ifap` is a valid out-pointer; freed with `freeifaddrs` on success.
    if unsafe { libc::getifaddrs(&raw mut ifap) } != 0 || ifap.is_null() {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` points to a valid `sockaddr` header.
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if family == libc::AF_INET {
                // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in` layout.
                let sin = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                out.insert(IpAddr::V4(ip));
            } else if family == libc::AF_INET6 {
                // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6` layout.
                let sin6 = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                out.insert(canonical_ip(IpAddr::V6(ip)));
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `ifap` was returned by a successful `getifaddrs` call.
    unsafe { libc::freeifaddrs(ifap) };
    out
}

fn collect_proc_net_local_ips() -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    if let Ok(raw) = fs::read_to_string("/proc/net/fib_trie") {
        parse_fib_trie_local_ipv4(&raw, &mut out);
    }
    if let Ok(raw) = fs::read_to_string("/proc/net/if_inet6") {
        parse_if_inet6_local_ipv6(&raw, &mut out);
    }
    out
}

/// Parses `/32 host LOCAL` IPv4 interface addresses out of Linux `/proc/net/fib_trie`.
pub(crate) fn parse_fib_trie_local_ipv4(text: &str, out: &mut BTreeSet<IpAddr>) {
    let mut last_ip: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("|-- ") {
            last_ip = rest.trim().parse::<Ipv4Addr>().ok();
        } else if trimmed == "/32 host LOCAL"
            && let Some(ip) = last_ip.take()
        {
            out.insert(IpAddr::V4(ip));
        } else if trimmed.starts_with("+-- ") {
            last_ip = None;
        }
    }
}

/// Parses local IPv6 interface addresses out of Linux `/proc/net/if_inet6`.
pub(crate) fn parse_if_inet6_local_ipv6(text: &str, out: &mut BTreeSet<IpAddr>) {
    for line in text.lines() {
        let Some(hex_addr) = line.split_whitespace().next() else {
            continue;
        };
        if hex_addr.len() != 32 {
            continue;
        }
        if let Ok(bytes) = hex::decode(hex_addr)
            && let Ok(arr) = <[u8; 16]>::try_from(bytes)
        {
            out.insert(canonical_ip(IpAddr::V6(Ipv6Addr::from(arr))));
        }
    }
}

const fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

impl EgressAuthorizer for SandboxNetworkAuthorizer {
    fn authorize_connect(
        &self,
        policy: &SandboxProxyPolicy,
        mode: &FetchEgressMode,
        host: &str,
        port: u16,
        is_ip_literal: bool,
        observed_sni: Option<&str>,
    ) -> Result<(), ProxyError> {
        validate_domain(&policy.disclosure_domain)?;
        if !is_ip_literal && self.is_denied_host_suffix(host) {
            return Err(ProxyError::PolicyDenied {
                reason: format!("CONNECT host `{host}` matches a denied internal host suffix"),
            });
        }
        if matches!(mode, FetchEgressMode::CacheOnly) {
            return Err(ProxyError::PolicyDenied {
                reason: format!(
                    "outbound CONNECT `{host}:{port}` denied in cache-only mode (sandbox {})",
                    policy.sandbox_id
                ),
            });
        }
        let allow_tainted_cidr = matches!(
            mode,
            FetchEgressMode::AttenuatedNetwork {
                allow_tainted_explicit_cidr: true,
                ..
            }
        );
        let connect_pol = policy.to_connect_policy(allow_tainted_cidr);
        if core_authorize_connect(&connect_pol, host, port, is_ip_literal, observed_sni) {
            Ok(())
        } else {
            Err(ProxyError::PolicyDenied {
                reason: format!(
                    "CONNECT `{host}:{port}` denied for sandbox {} (domain `{}`)",
                    policy.sandbox_id, policy.disclosure_domain
                ),
            })
        }
    }

    fn authorize_arbitrary_url(
        &self,
        ctx: &FetchRequestContext,
        mode: &FetchEgressMode,
        target: &ParsedTarget,
    ) -> Result<(), ProxyError> {
        validate_domain(&ctx.disclosure_domain)?;
        if target.literal_ip.is_none() && self.is_denied_host_suffix(&target.host) {
            return Err(ProxyError::PolicyDenied {
                reason: format!(
                    "URL host `{}` matches a denied internal host suffix",
                    target.host
                ),
            });
        }
        if core_authorize_arbitrary_url(
            mode.kind(),
            ctx.allow_fetch_network,
            &ctx.network,
            &ctx.disclosure_domain,
            target.literal_ip.is_some(),
        ) {
            Ok(())
        } else {
            Err(ProxyError::PolicyDenied {
                reason: format!(
                    "arbitrary URL `{}` denied for domain `{}`",
                    target.host, ctx.disclosure_domain
                ),
            })
        }
    }

    fn authorize_resolved_addr(
        &self,
        ctx: &FetchRequestContext,
        mode: &FetchEgressMode,
        addr: SocketAddr,
        mirror: Option<&MirrorEndpoint>,
    ) -> Result<(), ProxyError> {
        let canon = canonical_ip(addr.ip());

        // Unconditionally block the sandbox subnet, operator-denied CIDRs, and
        // local host interface IPs even when covered by an explicit
        // `Target::Cidr` or `allow_private_ip` mirror (unless explicitly
        // overridden in a unit test for loopback).
        if !self.loopback_allowed_for_test(canon) {
            if self.is_in_sandbox_subnet(canon) {
                return Err(ProxyError::PolicyDenied {
                    reason: format!(
                        "resolved address `{addr}` lies inside the forbidden sandbox subnet"
                    ),
                });
            }
            if self.is_in_denied_cidr(canon) {
                return Err(ProxyError::PolicyDenied {
                    reason: format!(
                        "resolved address `{addr}` lies inside an operator-denied CIDR"
                    ),
                });
            }
            if self.is_local_interface_ip(canon) {
                return Err(ProxyError::PolicyDenied {
                    reason: format!(
                        "resolved address `{addr}` matches a local host interface address"
                    ),
                });
            }
        }

        if let Some(endpoint) = mirror {
            if endpoint.allow_private_ip {
                if self.loopback_allowed_for_test(canon) {
                    return Ok(());
                }
                match canon {
                    IpAddr::V4(v4) => {
                        if is_ipv4_forbidden_for_private_mirror(v4) {
                            return Err(ProxyError::PolicyDenied {
                                reason: format!(
                                    "mirror resolved to unconditionally forbidden IPv4 `{addr}`"
                                ),
                            });
                        }
                        return Ok(());
                    }
                    IpAddr::V6(v6) => {
                        if !mode.allow_ipv6() {
                            return Err(ProxyError::PolicyDenied {
                                reason: format!(
                                    "mirror resolved to IPv6 `{addr}` while IPv6 egress is disabled"
                                ),
                            });
                        }
                        if !is_global_unicast_ipv6(v6) && !is_ipv6_ula(v6) {
                            return Err(ProxyError::PolicyDenied {
                                reason: format!(
                                    "mirror resolved to forbidden IPv6 address `{addr}`"
                                ),
                            });
                        }
                        if is_ipv6_always_forbidden(v6) && !is_ipv6_ula(v6) {
                            return Err(ProxyError::PolicyDenied {
                                reason: format!(
                                    "mirror resolved to unconditionally forbidden IPv6 `{addr}`"
                                ),
                            });
                        }
                        return Ok(());
                    }
                }
            }
            let internet_only = Network {
                dns: true,
                allow: vec![Allow {
                    target: Target::Internet,
                    port: None,
                    proto: Some(Proto::Tcp),
                }],
                publish: Vec::new(),
                host_allowlist: Vec::new(),
                proxy_only: false,
            };
            if is_ip_allowed(&internet_only, addr.ip(), addr.port(), mode.allow_ipv6()) {
                return Ok(());
            }
            return Err(ProxyError::PolicyDenied {
                reason: format!("public mirror resolved to reserved address `{addr}`"),
            });
        }

        if core_authorize_resolved_addr(
            &ctx.network,
            &ctx.disclosure_domain,
            addr.ip(),
            addr.port(),
            mode.allow_ipv6(),
        ) {
            Ok(())
        } else {
            Err(ProxyError::PolicyDenied {
                reason: format!("resolved address `{addr}` is denied by sandbox network policy"),
            })
        }
    }
}
