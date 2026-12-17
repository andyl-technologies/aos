//! Authentication, authorization, and shared HTTP response helpers for
//! `terraned` protocol surfaces.
//!
//! All four protocol surfaces share [`check_auth`], which enforces possession
//! signatures and active caller token revocation before revealing writability
//! or ref-scope denial, binds authorization requests to each surface's backing
//! view path, and records nonces in the shared [`ReplayCache`].

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, Preimage, Proof, ReplayCache, TokenSignatureScheme,
    Verb, authorize, parse_authorization_header_within_limits,
};
use terrane_catalog::RecallSet;
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_wire::edge::PRIVATE_CACHE_CONTROL;

use super::{SurfaceExposurePolicy, SurfaceId, SurfaceWriter, surface_storage_ref_path};

/// Per-request cryptographic verification context supplied by `terraned`.
pub struct SurfaceAuthContext<'a> {
    /// Configured Ed25519 issuer public keys.
    pub issuers: &'a [Vec<u8>],
    /// Monotonic proof replay cache shared with the gateway.
    pub replay: &'a mut ReplayCache,
    /// Active effective recall set (global + domain + snapshot) used to enforce
    /// immediate caller token revocation.
    pub active_recalls: &'a RecallSet,
    /// Current wall-clock time in Unix seconds.
    pub now: u64,
    /// Fresh 16-byte nonce for unpredictable upload session identifiers.
    pub nonce: [u8; 16],
    /// Already-verified writer metadata reused on internal WAL retry attempts
    /// or host-UID Unix-socket REAPI requests.
    pub preverified_writer: Option<SurfaceWriter>,
    /// Disclosure [`Domain`] to which [`Self::preverified_writer`] is strictly
    /// scoped (`None` allows any domain only when explicitly intended; Unix
    /// REAPI peers and WAL retries always bind this to a concrete domain).
    pub preverified_domain: Option<Domain>,
}

/// Outcome of a failed surface authentication or authorization check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthCheckError {
    Unauthenticated,
    Forbidden,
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
    auth: &mut SurfaceAuthContext<'_>,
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
        return Err(AuthCheckError::Unauthenticated);
    }

    let envelope = Envelope::of(
        method.as_str().as_bytes(),
        raw_target.as_bytes(),
        body,
        &proof,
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

    let _ = auth
        .replay
        .record(auth.now, proof.timestamp, proof.nonce.clone());
    let author = std::str::from_utf8(&token.root.subject)
        .ok()
        .filter(|s| !s.is_empty())
        .map_or_else(|| "terraned-surface".to_owned(), str::to_owned);
    *writer_out = Some(SurfaceWriter {
        token_id: Digest::new(*token_id.as_bytes()),
        author,
        origin_claims: token.root.claims,
    });
    Ok(())
}

/// Cryptographically pre-verifies a surface request's token, active revocation,
/// possession proof, and authorization scope WITHOUT mutating the replay cache.
///
/// Used before triggering any backing-store pack-cache warmups for private
/// REAPI domains so unauthenticated or unauthorized callers cannot observe
/// timing/S3 side effects.
#[allow(clippy::too_many_arguments)]
pub(crate) fn preverify_surface_auth(
    surface: SurfaceId,
    policy: &SurfaceExposurePolicy,
    verb: Verb,
    method: &Method,
    raw_target: &str,
    headers: &HeaderMap,
    body: &[u8],
    issuers: &[Vec<u8>],
    replay: &ReplayCache,
    active_recalls: &RecallSet,
    now: u64,
) -> bool {
    if !policy.enabled || (verb == Verb::Commit && !policy.writable) {
        return false;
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
    let envelope = Envelope::of(
        method.as_str().as_bytes(),
        raw_target.as_bytes(),
        body,
        &proof,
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

/// Translates an [`AuthCheckError`] into a plain-text HTTP `401`/`403` response.
pub(super) fn auth_error_http(err: AuthCheckError) -> Response<Body> {
    match err {
        AuthCheckError::Unauthenticated => status_response(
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
