//! Egress policy engine, URL/redirect/digest parsing, and [`EgressAuthorizer`].
//!
//! Delegates all core IPv4/IPv4-mapped-IPv6/IPv6, `SO_MARK`, hostname-allowlist,
//! `CONNECT`+SNI, and monotonic network attenuation decisions directly to the
//! Lean-verified functions in [`aos_sandbox_core::net_proxy`].

use std::net::{IpAddr, SocketAddr};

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

use super::traits::{FetchDigest, FetchHashAlg, ProxyError};

/// Default maximum length in bytes accepted for a guest-supplied URL.
pub const DEFAULT_MAX_URL_LEN: usize = 2048;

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

    /// Returns the canonical origin (`scheme://host:port`) of this mirror for
    /// cross-origin redirect auth stripping and connection-pool isolation.
    #[must_use]
    pub fn origin(&self) -> Option<String> {
        let parsed = Url::parse(&self.base_url).ok()?;
        let host = parsed.host_str()?;
        let port = parsed.port_or_known_default()?;
        Some(format!("{}://{host}:{port}", parsed.scheme()))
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
    let origin = format!("{}://{host_trimmed}:{port}", parsed.scheme());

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

/// Default [`EgressAuthorizer`] implementing the Lean-verified rules in
/// [`aos_sandbox_core::net_proxy`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxNetworkAuthorizer;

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
        if let Some(endpoint) = mirror {
            if endpoint.allow_private_ip {
                return Ok(());
            }
            let internet_only = Network {
                dns: true,
                allow: vec![Allow {
                    target: Target::Internet,
                    port: None,
                    proto: Some(Proto::Tcp),
                }],
                publish: Vec::new(),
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
