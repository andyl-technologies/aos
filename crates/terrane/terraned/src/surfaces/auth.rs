//! Authentication, authorization, HTTP `Range` parsing, and shared response
//! helpers for `terraned` protocol surfaces.
//!
//! All four protocol surfaces share [`check_auth`], which enforces possession
//! signatures and active caller token revocation before revealing writability
//! or ref-scope denial, binds authorization requests to each surface's backing
//! view path, and atomically records nonces in the shared [`ShardedReplayCache`].
//!
//! When opt-in [`SurfaceBearerRule`] entries are configured (via
//! `--surface-bearer-token-file` or `[gateway].surfaceBearerTokens`),
//! [`check_auth`] also accepts `Authorization: Bearer <token>` on TCP/TLS
//! surfaces for stock Bazel, Nix, OCI, and GitHub Actions clients while
//! keeping `Authorization: Terrane` + `Terrane-Proof` as the default
//! fail-closed authentication mode.

use std::collections::BTreeMap;
use std::path::Path;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use serde::Deserialize;
use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, Preimage, Proof, ShardedReplayCache,
    TokenSignatureScheme, Verb, authorize, parse_authorization_header_within_limits,
};
use terrane_catalog::RecallSet;
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_wire::edge::PRIVATE_CACHE_CONTROL;

use super::{SurfaceExposurePolicy, SurfaceId, SurfaceWriter, surface_storage_ref_path};

/// Domain separation tag for bearer-token identity digests used in active
/// recall checks and upload-session ownership tracking.
const BEARER_TOKEN_ID_DOMAIN: &[u8] = b"terrane-bearer-token-v1";

/// One opt-in bearer-token authorization rule for stock TCP/TLS surface clients
/// (`--remote_header=Authorization=Bearer ...`, Docker/OCI, Nix, Actions).
///
/// Configured via `--surface-bearer-token-file` or
/// `[gateway].surfaceBearerTokens`. When the rule list is empty (the default),
/// bearer tokens are rejected fail-closed.
#[derive(Clone, PartialEq, Eq)]
pub struct SurfaceBearerRule {
    /// Expected opaque or JWT bearer token string (compared in constant time via
    /// BLAKE3 digest).
    pub token: String,
    /// Human-readable subject recorded on [`SurfaceWriter::author`].
    pub subject: String,
    /// Disclosure [`Domain`] authorized by this rule.
    pub domain: Domain,
    /// Permitted protocol surfaces (empty permits all enabled surfaces).
    pub surfaces: Vec<SurfaceId>,
    /// Optional OCI repository allowlist (empty permits all repositories).
    pub oci_repos: Vec<String>,
    /// Whether [`Verb::Read`] requests are authorized.
    pub can_read: bool,
    /// Whether [`Verb::Commit`] requests are authorized.
    pub can_commit: bool,
}

impl std::fmt::Debug for SurfaceBearerRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SurfaceBearerRule")
            .field("token", &"[REDACTED]")
            .field("subject", &self.subject)
            .field("domain", &self.domain)
            .field("surfaces", &self.surfaces)
            .field("oci_repos", &self.oci_repos)
            .field("can_read", &self.can_read)
            .field("can_commit", &self.can_commit)
            .finish()
    }
}

impl SurfaceBearerRule {
    /// Returns whether this rule permits `surface`.
    #[must_use]
    pub fn permits_surface(&self, surface: SurfaceId) -> bool {
        self.surfaces.is_empty() || self.surfaces.contains(&surface)
    }

    /// Returns whether this rule permits accessing OCI repository `repo`.
    #[must_use]
    pub fn permits_oci_repo(&self, repo: &str) -> bool {
        self.oci_repos.is_empty() || self.oci_repos.iter().any(|allowed| allowed == repo)
    }
}

/// Computes the deterministic domain-separated BLAKE3 [`Digest`] identifying a
/// bearer token for revocation checks and session ownership isolation.
#[must_use]
pub fn bearer_token_id(token: &str) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BEARER_TOKEN_ID_DOMAIN);
    hasher.update(&[0u8]);
    hasher.update(token.as_bytes());
    Digest::new(*hasher.finalize().as_bytes())
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    if tok.is_empty() { None } else { Some(tok) }
}

fn find_matching_bearer_rule<'a>(
    rules: &'a [SurfaceBearerRule],
    presented: &str,
) -> Option<&'a SurfaceBearerRule> {
    let presented_id = bearer_token_id(presented);
    let mut matched: Option<&SurfaceBearerRule> = None;
    for rule in rules {
        let candidate_id = bearer_token_id(&rule.token);
        if constant_time_eq_32(presented_id.as_bytes(), candidate_id.as_bytes()) {
            matched = Some(rule);
        }
    }
    matched
}

#[derive(Deserialize)]
struct RawBearerRule {
    token: String,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default = "default_public_domain")]
    domain: String,
    #[serde(default)]
    surfaces: Vec<String>,
    #[serde(default)]
    oci_repos: Vec<String>,
    #[serde(default = "default_true")]
    read: bool,
    #[serde(default)]
    commit: bool,
}

fn default_public_domain() -> String {
    "public".to_owned()
}

const fn default_true() -> bool {
    true
}

fn parse_domain_str(raw: &str) -> Result<Domain, String> {
    if raw == "public" {
        return Ok(Domain::Public);
    }
    if let Some(priv_name) = raw.strip_prefix("private/") {
        return Domain::private_from_str(priv_name)
            .map_err(|_| format!("invalid bearer token domain `{raw}`"));
    }
    Err(format!(
        "invalid bearer token domain `{raw}` (expected `public` or `private/<name>`)"
    ))
}

fn parse_surface_str(raw: &str) -> Result<SurfaceId, String> {
    match raw {
        "nix" => Ok(SurfaceId::Nix),
        "reapi" => Ok(SurfaceId::Reapi),
        "oci" => Ok(SurfaceId::Oci),
        "actions" => Ok(SurfaceId::Actions),
        other => Err(format!("unknown bearer token surface `{other}`")),
    }
}

/// Loads opt-in [`SurfaceBearerRule`] entries from a JSON array file on disk.
///
/// # Errors
///
/// Returns an error string if reading, parsing, or validating any entry fails.
pub fn load_surface_bearer_tokens(path: &Path) -> Result<Vec<SurfaceBearerRule>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("read surface bearer token file {}: {err}", path.display()))?;
    let parsed: Vec<RawBearerRule> = serde_json::from_str(&raw)
        .map_err(|err| format!("parse surface bearer token file {}: {err}", path.display()))?;
    let mut out = Vec::with_capacity(parsed.len());
    for (idx, item) in parsed.into_iter().enumerate() {
        if item.token.trim().is_empty() {
            return Err(format!(
                "surface bearer token entry #{idx} in {} has empty token",
                path.display()
            ));
        }
        let domain = parse_domain_str(&item.domain)?;
        let mut surfaces = Vec::with_capacity(item.surfaces.len());
        for s in item.surfaces {
            surfaces.push(parse_surface_str(&s)?);
        }
        let subject = item
            .subject
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("bearer-{idx}"));
        out.push(SurfaceBearerRule {
            token: item.token,
            subject,
            domain,
            surfaces,
            oci_repos: item.oci_repos,
            can_read: item.read,
            can_commit: item.commit,
        });
    }
    Ok(out)
}

/// Per-request cryptographic verification context supplied by `terraned`.
pub struct SurfaceAuthContext<'a> {
    /// Configured Ed25519 issuer public keys.
    pub issuers: &'a [Vec<u8>],
    /// Sharded monotonic proof replay cache shared with the gateway.
    pub replay: &'a ShardedReplayCache,
    /// Active effective recall set (global + domain + snapshot) used to enforce
    /// immediate caller token revocation.
    pub active_recalls: &'a RecallSet,
    /// Current wall-clock time in Unix seconds.
    pub now: u64,
    /// Fresh 16-byte nonce for unpredictable upload session identifiers.
    pub nonce: [u8; 16],
    /// Optional precomputed SHA-256 hash of the HTTP request body (used when
    /// large upload bodies were streamed directly to disk).
    pub precomputed_body_hash: Option<[u8; 32]>,
    /// Already-verified writer metadata reused on host-UID Unix-socket REAPI
    /// requests and loopback-only Nix sidecar requests.
    pub preverified_writer: Option<SurfaceWriter>,
    /// Disclosure [`Domain`] to which [`Self::preverified_writer`] is strictly
    /// scoped (`None` allows any domain only when explicitly intended; Unix
    /// REAPI and loopback Nix peers always bind this to a concrete domain).
    pub preverified_domain: Option<Domain>,
    /// Optional opt-in bearer-token authorization rules for stock TCP/TLS clients.
    pub bearer_tokens: &'a [SurfaceBearerRule],
    /// Raw decoded CBOR bytes from an optional `Terrane-Selector` header bound
    /// into `Terrane-Proof` verification (empty when absent or not applicable).
    pub selector_bytes: &'a [u8],
}

/// Outcome of a failed surface authentication or authorization check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthCheckError {
    Unauthenticated,
    ReplayRejected,
    Forbidden,
}

fn build_envelope(
    method: &Method,
    raw_target: &str,
    body: &[u8],
    proof: &Proof,
    precomputed_body_hash: Option<[u8; 32]>,
    selector_bytes: &[u8],
) -> Envelope {
    match precomputed_body_hash {
        Some(hash) => Envelope::from_body_hash(
            method.as_str().as_bytes(),
            raw_target.as_bytes(),
            hash.to_vec(),
            proof,
            selector_bytes,
        ),
        None => Envelope::of_with_selector(
            method.as_str().as_bytes(),
            raw_target.as_bytes(),
            body,
            proof,
            selector_bytes,
        ),
    }
}

/// Verifies authentication and authorization for one surface request, always
/// authenticating the caller and enforcing active token revocation before
/// revealing `!policy.writable` or scope boundaries.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_auth(
    surface: SurfaceId,
    policy: &SurfaceExposurePolicy,
    verb: Verb,
    method: &Method,
    raw_target: &str,
    headers: &HeaderMap,
    body: &[u8],
    auth: &SurfaceAuthContext<'_>,
    writer_out: &mut Option<SurfaceWriter>,
) -> Result<(), AuthCheckError> {
    if let Some(verified) = &auth.preverified_writer
        && auth
            .preverified_domain
            .as_ref()
            .is_none_or(|allowed| allowed == &policy.domain)
    {
        if !policy.enabled {
            return Err(AuthCheckError::Forbidden);
        }
        if verb == Verb::Commit && !policy.writable {
            return Err(AuthCheckError::Forbidden);
        }
        *writer_out = Some(verified.clone());
        return Ok(());
    }

    let has_auth_header = headers.contains_key(header::AUTHORIZATION);
    if verb == Verb::Read
        && policy.public_read
        && policy.domain == Domain::Public
        && !has_auth_header
    {
        return Ok(());
    }

    // Opt-in `Authorization: Bearer <token>` path for stock TCP/TLS clients.
    if let Some(presented_bearer) = extract_bearer_token(headers) {
        let Some(rule) = find_matching_bearer_rule(auth.bearer_tokens, presented_bearer) else {
            return Err(AuthCheckError::Unauthenticated);
        };
        let token_id = bearer_token_id(presented_bearer);
        if auth.active_recalls.is_token_revoked(token_id) {
            return Err(AuthCheckError::Unauthenticated);
        }
        if rule.domain != policy.domain || !rule.permits_surface(surface) {
            return Err(AuthCheckError::Forbidden);
        }
        if verb == Verb::Commit && (!policy.writable || !rule.can_commit) {
            return Err(AuthCheckError::Forbidden);
        }
        if verb == Verb::Read && !rule.can_read {
            return Err(AuthCheckError::Forbidden);
        }
        let mut claims = Vec::new();
        if !rule.oci_repos.is_empty() {
            claims.push((
                b"terrane.oci_repos".to_vec(),
                rule.oci_repos.join(",").into_bytes(),
            ));
        }
        if rule.can_read {
            claims.push((b"terrane.can_read".to_vec(), b"1".to_vec()));
        }
        *writer_out = Some(SurfaceWriter {
            token_id,
            author: rule.subject.clone(),
            origin_claims: claims,
            token: None,
        });
        return Ok(());
    }

    let token_hdr = headers
        .get(header::AUTHORIZATION)
        .ok_or(AuthCheckError::Unauthenticated)?;
    let token = parse_authorization_header_within_limits(token_hdr.as_bytes())
        .map_err(|_| AuthCheckError::Unauthenticated)?;

    let proof_hdr = headers
        .get("terrane-proof")
        .ok_or(AuthCheckError::Unauthenticated)?;
    let proof =
        Proof::parse_header(proof_hdr.as_bytes()).map_err(|_| AuthCheckError::Unauthenticated)?;

    if !auth.replay.accepts(auth.now, proof.timestamp, &proof.nonce) {
        return Err(AuthCheckError::ReplayRejected);
    }

    let envelope = build_envelope(
        method,
        raw_target,
        body,
        &proof,
        auth.precomputed_body_hash,
        auth.selector_bytes,
    );
    let scheme = Ed25519TokenScheme::new(&envelope);

    if auth.now >= token.root.expiry || !token.verified(&scheme, auth.issuers) {
        return Err(AuthCheckError::Unauthenticated);
    }

    let token_id = token.id().map_err(|_| AuthCheckError::Unauthenticated)?;
    if auth.active_recalls.is_token_revoked(token_id) {
        return Err(AuthCheckError::Unauthenticated);
    }

    let ref_name = Some(
        policy
            .ref_path
            .clone()
            .unwrap_or_else(|| surface_storage_ref_path(surface)),
    );
    let authz_req = AuthzRequest {
        domain: policy.domain.clone(),
        ref_name,
        verb,
    };

    // Verify possession signature before returning any authorization-level
    // 403 (`!policy.writable` or ref-scope denial) so unauthenticated
    // callers never learn exposure writability or grant boundaries.
    let req_bytes = scheme
        .encode(Preimage::Request {
            previous: token.last_signature(),
            request: &authz_req,
        })
        .map_err(|_| AuthCheckError::Unauthenticated)?;
    if !scheme.verify(token.holder(), &req_bytes, &proof.signature) {
        return Err(AuthCheckError::Unauthenticated);
    }

    if verb == Verb::Commit && !policy.writable {
        return Err(AuthCheckError::Forbidden);
    }

    if !token.scope().permits(auth.now, &authz_req) {
        return Err(AuthCheckError::Forbidden);
    }

    if !authorize(
        &scheme,
        auth.issuers,
        auth.now,
        &token,
        &authz_req,
        &proof.signature,
    ) {
        return Err(AuthCheckError::Unauthenticated);
    }

    if !auth
        .replay
        .accept_and_record(auth.now, proof.timestamp, proof.nonce.clone())
    {
        return Err(AuthCheckError::ReplayRejected);
    }
    let author = std::str::from_utf8(&token.root.subject)
        .ok()
        .filter(|s| !s.is_empty())
        .map_or_else(|| "terraned-surface".to_owned(), str::to_owned);
    *writer_out = Some(SurfaceWriter {
        token_id: Digest::new(*token_id.as_bytes()),
        author,
        origin_claims: token.root.claims.clone(),
        token: Some(token),
    });
    Ok(())
}

/// Verifies whether the authenticated caller of an OCI `MountBlob` request is
/// authorized to read from `source_repo`.
///
/// Checks:
/// - For bearer tokens: `rule.can_read` AND `rule.permits_oci_repo(source_repo)`.
/// - For `Authorization: Terrane` tokens: `token.scope().permits(now, Verb::Read)`
///   on the OCI exposure view AND any optional `oci_repos` origin claim allows
///   `source_repo`.
/// - Public-read exposures permit reading public source repositories.
pub(super) fn caller_can_read_oci_source_repo(
    policy: &SurfaceExposurePolicy,
    headers: &HeaderMap,
    bearer_tokens: &[SurfaceBearerRule],
    now: u64,
    source_repo: &str,
) -> bool {
    if let Some(presented_bearer) = extract_bearer_token(headers) {
        let Some(rule) = find_matching_bearer_rule(bearer_tokens, presented_bearer) else {
            return false;
        };
        return rule.domain == policy.domain
            && rule.permits_surface(SurfaceId::Oci)
            && rule.can_read
            && rule.permits_oci_repo(source_repo);
    }

    if let Some(token_hdr) = headers.get(header::AUTHORIZATION)
        && let Ok(token) = parse_authorization_header_within_limits(token_hdr.as_bytes())
    {
        // Enforce any explicit `oci_repos` / `terrane.oci_repos` claim allowlist.
        if let Some((_, allowed_raw)) = token
            .root
            .claims
            .iter()
            .find(|(k, _)| k.as_slice() == b"oci_repos" || k.as_slice() == b"terrane.oci_repos")
        {
            let Ok(allowed_str) = std::str::from_utf8(allowed_raw) else {
                return false;
            };
            if !allowed_str
                .split(',')
                .map(str::trim)
                .any(|repo| repo == source_repo)
            {
                return false;
            }
        }
        let ref_name = Some(
            policy
                .ref_path
                .clone()
                .unwrap_or_else(|| surface_storage_ref_path(SurfaceId::Oci)),
        );
        let read_req = AuthzRequest {
            domain: policy.domain.clone(),
            ref_name,
            verb: Verb::Read,
        };
        return token.scope().permits(now, &read_req);
    }

    policy.public_read && policy.domain == Domain::Public
}

/// Cryptographically pre-verifies a surface request's token, active revocation,
/// possession proof, and authorization scope WITHOUT mutating the replay cache.
///
/// Used before lazily loading a previously unseen `private/<name>` domain from
/// the backing object store so unauthenticated callers never trigger store I/O.
#[allow(clippy::too_many_arguments)]
pub(crate) fn preverify_surface_auth(
    surface: SurfaceId,
    policy: &SurfaceExposurePolicy,
    verb: Verb,
    method: &Method,
    raw_target: &str,
    headers: &HeaderMap,
    body: &[u8],
    precomputed_body_hash: Option<[u8; 32]>,
    selector_bytes: &[u8],
    issuers: &[Vec<u8>],
    bearer_tokens: &[SurfaceBearerRule],
    replay: &ShardedReplayCache,
    active_recalls: &RecallSet,
    now: u64,
) -> bool {
    if !policy.enabled || (verb == Verb::Commit && !policy.writable) {
        return false;
    }
    if let Some(presented_bearer) = extract_bearer_token(headers) {
        let Some(rule) = find_matching_bearer_rule(bearer_tokens, presented_bearer) else {
            return false;
        };
        if active_recalls.is_token_revoked(bearer_token_id(presented_bearer)) {
            return false;
        }
        let verb_ok = match verb {
            Verb::Read => rule.can_read,
            Verb::Commit => rule.can_commit,
            _ => false,
        };
        return rule.domain == policy.domain && rule.permits_surface(surface) && verb_ok;
    }
    let Some(token_hdr) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(token) = parse_authorization_header_within_limits(token_hdr.as_bytes()) else {
        return false;
    };
    let Some(proof_hdr) = headers.get("terrane-proof") else {
        return false;
    };
    let Ok(proof) = Proof::parse_header(proof_hdr.as_bytes()) else {
        return false;
    };
    if !replay.accepts(now, proof.timestamp, &proof.nonce) {
        return false;
    }
    let envelope = build_envelope(
        method,
        raw_target,
        body,
        &proof,
        precomputed_body_hash,
        selector_bytes,
    );
    let scheme = Ed25519TokenScheme::new(&envelope);
    if now >= token.root.expiry || !token.verified(&scheme, issuers) {
        return false;
    }
    let Ok(token_id) = token.id() else {
        return false;
    };
    if active_recalls.is_token_revoked(token_id) {
        return false;
    }
    let ref_name = Some(
        policy
            .ref_path
            .clone()
            .unwrap_or_else(|| surface_storage_ref_path(surface)),
    );
    let authz_req = AuthzRequest {
        domain: policy.domain.clone(),
        ref_name,
        verb,
    };
    authorize(&scheme, issuers, now, &token, &authz_req, &proof.signature)
}

/// Parsed single-range HTTP `Range: bytes=...` header for surface downloads
/// (OCI blobs and GitHub Actions archives).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParsedHttpRange {
    /// No `Range` header was present.
    None,
    /// Valid inclusive byte range `[start, end_inclusive]`.
    Single { start: u64, end_inclusive: u64 },
    /// Malformed, multi-range, or out-of-bounds `Range` header (`416`).
    Unsatisfiable,
}

/// Parses an RFC 9110 single byte range (`bytes=start-end`, `bytes=start-`, or
/// `bytes=-suffix`) against `total_len`.
#[must_use]
pub(super) fn parse_http_range_header(headers: &HeaderMap, total_len: u64) -> ParsedHttpRange {
    let mut values = headers.get_all(header::RANGE).iter();
    let Some(first) = values.next() else {
        return ParsedHttpRange::None;
    };
    if values.next().is_some() {
        return ParsedHttpRange::Unsatisfiable;
    }
    let Ok(raw) = first.to_str() else {
        return ParsedHttpRange::Unsatisfiable;
    };
    let Some(spec) = raw.trim().strip_prefix("bytes=") else {
        return ParsedHttpRange::Unsatisfiable;
    };
    if spec.contains(',') || total_len == 0 {
        return ParsedHttpRange::Unsatisfiable;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return ParsedHttpRange::Unsatisfiable;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        // Suffix byte range: `bytes=-<suffix_len>`
        let Ok(suffix) = end_s.parse::<u64>() else {
            return ParsedHttpRange::Unsatisfiable;
        };
        if suffix == 0 {
            return ParsedHttpRange::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return ParsedHttpRange::Single {
            start,
            end_inclusive: total_len - 1,
        };
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return ParsedHttpRange::Unsatisfiable;
    };
    if start >= total_len {
        return ParsedHttpRange::Unsatisfiable;
    }
    let end_inclusive = if end_s.is_empty() {
        total_len - 1
    } else {
        let Ok(end) = end_s.parse::<u64>() else {
            return ParsedHttpRange::Unsatisfiable;
        };
        if end < start {
            return ParsedHttpRange::Unsatisfiable;
        }
        end.min(total_len - 1)
    };
    ParsedHttpRange::Single {
        start,
        end_inclusive,
    }
}

/// Derives an externally reachable `scheme://host` base URL from configured
/// `[gateway].publicUrl` or incoming HTTP `Host` / `X-Forwarded-Proto` headers.
///
/// Returns `None` when neither `public_url` nor a valid `Host` header is
/// present (e.g. bare in-process unit test `oneshot` requests).
#[must_use]
pub(super) fn derive_public_base_url(
    public_url: Option<&str>,
    tls_enabled: bool,
    headers: &HeaderMap,
) -> Option<String> {
    if let Some(configured) = public_url {
        let trimmed = configured.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && !h.contains('/')
                && !h.contains(' ')
                && !h.contains('\r')
                && !h.contains('\n')
        })?;
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim())
        .filter(|&s| s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http"))
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| {
            if tls_enabled {
                "https".to_owned()
            } else {
                "http".to_owned()
            }
        });
    Some(format!("{scheme}://{host}"))
}

/// Attaches `Cache-Control: private, no-store` to `resp` when `domain` is a
/// private disclosure domain.
pub(super) fn apply_private_cache_control(resp: &mut Response<Body>, domain: &Domain) {
    if matches!(domain, Domain::Private(_)) {
        set_header(resp, header::CACHE_CONTROL, PRIVATE_CACHE_CONTROL);
    }
}

/// Inserts a header on `resp` when `value` is a valid HTTP header value.
pub(super) fn set_header(resp: &mut Response<Body>, name: HeaderName, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        resp.headers_mut().insert(name, val);
    }
}

/// Builds an HTTP response with `status`, `Content-Type`, and raw body bytes.
pub(super) fn status_response(
    status: StatusCode,
    content_type: &str,
    body: Vec<u8>,
) -> Response<Body> {
    let mut builder = Response::builder().status(status);
    if let Ok(val) = HeaderValue::from_str(content_type) {
        builder = builder.header(header::CONTENT_TYPE, val);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Builds an HTTP streaming response with `status`, `Content-Type`,
/// `Content-Length`, and a [`Body`] stream.
pub(super) fn streaming_response(
    status: StatusCode,
    content_type: &str,
    content_length: u64,
    body: Body,
) -> Response<Body> {
    let mut builder = Response::builder().status(status);
    if let Ok(val) = HeaderValue::from_str(content_type) {
        builder = builder.header(header::CONTENT_TYPE, val);
    }
    if let Ok(val) = HeaderValue::from_str(&content_length.to_string()) {
        builder = builder.header(header::CONTENT_LENGTH, val);
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Translates an [`AuthCheckError`] into a plain-text HTTP `401`/`403` response.
pub(super) fn auth_error_http(err: AuthCheckError) -> Response<Body> {
    match err {
        AuthCheckError::Unauthenticated | AuthCheckError::ReplayRejected => status_response(
            StatusCode::UNAUTHORIZED,
            "text/plain",
            b"unauthorized".to_vec(),
        ),
        AuthCheckError::Forbidden => {
            status_response(StatusCode::FORBIDDEN, "text/plain", b"forbidden".to_vec())
        }
    }
}

/// Translates an [`AuthCheckError`] honoring [`SurfaceExposurePolicy::hide_existence`]:
/// returns `404 Not Found` when existence hiding is enabled, otherwise delegates
/// to [`auth_error_http`].
pub(super) fn auth_error_http_for_policy(
    err: AuthCheckError,
    policy: &SurfaceExposurePolicy,
) -> Response<Body> {
    if policy.hide_existence {
        return status_response(StatusCode::NOT_FOUND, "text/plain", b"not found".to_vec());
    }
    auth_error_http(err)
}

/// Splits raw `k=v&...` query parameters without URL decoding.
pub(super) fn parse_query_params(raw_query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && !k.is_empty()
        {
            out.insert(k.to_owned(), v.to_owned());
        }
    }
    out
}

/// Percent-decodes an RFC 3986 query value (treating `+` literally, decoding
/// `%XX` hex escapes).
#[must_use]
pub(super) fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
