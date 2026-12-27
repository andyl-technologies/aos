//! Inbound delivery route resolution, request attestation, and control-plane admission.

use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
use axum::Router;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
#[cfg(not(target_arch = "wasm32"))]
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use unicode_normalization::UnicodeNormalization as _;

use crate::service::{ReadAuthorization, RegistryServeOutcome, RpcError, RpcService};
use crate::web::host_delivery::HostRoutes;

use super::browse_routes::browse_dispatch;
use super::instance_oci;
use super::transport::{SharedState, auth_header, error_response, from_state, send_bridge};

pub(super) const DOMAIN_PROBE_PATH: &str = "/.well-known/aos-domain-probe";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DomainProbeQuery {
    nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransport {
    /// Actual listener scheme.
    pub scheme: String,
    /// `hub` or `layer7`, matching the immutable endpoint revision.
    pub ingress_kind: String,
    /// TLS-verified DNS/IP identity. Absent for cleartext HTTP.
    pub tls_identity: Option<aos_hub_db::db::InboundEndpointHost>,
}

impl VerifiedTransport {
    /// Builds transport facts from a runtime-verified absolute request URL.
    #[must_use]
    pub fn from_verified_url(url: &url::Url, ingress_kind: &str) -> Option<Self> {
        if !matches!(ingress_kind, "hub" | "layer7") {
            return None;
        }
        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https") {
            return None;
        }
        let host = canonical_endpoint_host(url.host_str()?).ok()?;
        Some(Self {
            scheme: scheme.to_owned(),
            ingress_kind: ingress_kind.to_owned(),
            tls_identity: (scheme == "https").then_some(host),
        })
    }
}

/// Route-access facts verified from a configured ingress assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccess {
    /// Exact verified private-network policy.
    pub boundary: Option<(String, i64)>,
    /// Exact verified external provider `(kind, resource, revision)`.
    pub external_provider: Option<(String, String, String)>,
}

/// Capability selected by the shared path classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryAudience {
    /// OCI Distribution API protocol (`v2` and `v2/...`).
    Oci,
    /// Registry Git protocol, immutable releases, and signed image objects.
    Git,
    /// Nix binary-cache protocol.
    NixCache,
    /// Human-readable Web surface.
    Web,
}

/// Typed route resolution carried to the internal delivery handler.
#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    /// Exact immutable route snapshot selected for this request.
    pub route: aos_hub_db::db::InboundRouteRecord,
    /// Route-relative canonical path, without a leading slash.
    pub surface_path: String,
    /// Capability selected from the surface kind and path.
    pub audience: DeliveryAudience,
    /// Whether the request carried a verified ingress attestation.
    pub attested: bool,
    /// Verified private-network boundary `(boundary_id, revision)` asserted
    /// for this request, used by `local_then_remote` placement policies.
    pub verified_local_boundary: Option<(String, i64)>,
    /// Inbound listener transport scheme (`"http"` or `"https"`), when known.
    pub scheme: Option<String>,
}

/// Verifies a configured ingress assertion and replaces any existing evidence.
///
/// An assertion header is always consumed. If no verifier is configured, its
/// presence is treated as a spoof attempt rather than ignored.
///
/// # Errors
///
/// Returns `401 Unauthorized` for an absent verifier, duplicate/malformed
/// header, invalid signature, expired assertion, or request mismatch.
#[allow(clippy::result_large_err)]
pub fn apply_delivery_attestation(
    mut request: Request,
    verifier: Option<&crate::delivery_attestation::IngressAssertionVerifier>,
    now: i64,
) -> Result<Request, Response> {
    use crate::delivery_attestation::DELIVERY_ATTESTATION_HEADER;

    let values = request
        .headers()
        .get_all(DELIVERY_ATTESTATION_HEADER)
        .iter()
        .collect::<Vec<_>>();
    if values.is_empty() {
        return Ok(request);
    }
    if values.len() != 1 {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    let compact = values[0]
        .to_str()
        .map_err(|_| StatusCode::UNAUTHORIZED.into_response())?
        .to_owned();
    request.headers_mut().remove(DELIVERY_ATTESTATION_HEADER);
    let verifier = verifier.ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;
    let uri_authority = request.uri().authority().map(|value| value.as_str());
    let host_authority = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if let (Some(uri), Some(host)) = (uri_authority, host_authority)
        && uri != host
    {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    let authority = uri_authority
        .or(host_authority)
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(request.uri().path());
    let verified = verifier
        .verify(
            &compact,
            request.method().as_str(),
            authority,
            path_and_query,
            now,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED.into_response())?;
    request.extensions_mut().insert(verified.transport.clone());
    request.extensions_mut().insert(verified);
    Ok(request)
}

/// Canonicalizes one raw HTTP request path under the delivery-path rules.
pub(super) fn canonical_request_path(raw: &str) -> Result<String, ()> {
    if !raw.starts_with('/') || raw.contains(['\\', '\0', '#']) || raw.contains("//") {
        return Err(());
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            if bytes[index].is_ascii_control() {
                return Err(());
            }
            decoded.push(bytes[index]);
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err(());
        }
        let hex = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let Some(high) = hex(bytes[index + 1]) else {
            return Err(());
        };
        let Some(low) = hex(bytes[index + 2]) else {
            return Err(());
        };
        let byte = high * 16 + low;
        // Encoded ASCII is never canonical. This includes `%25`, closing the
        // double-encoding ambiguity before a second decoder can see it.
        if byte.is_ascii() {
            return Err(());
        }
        decoded.push(byte);
        index += 3;
    }
    let decoded = String::from_utf8(decoded).map_err(|_| ())?;
    let normalized = decoded.nfc().collect::<String>();
    if normalized.len() > 1 && normalized.ends_with('/') {
        return Err(());
    }
    if normalized
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(());
    }
    Ok(normalized)
}

fn canonical_endpoint_host(host: &str) -> Result<aos_hub_db::db::InboundEndpointHost, ()> {
    use std::net::IpAddr;
    use std::str::FromStr as _;

    if host.is_empty()
        || host.ends_with('.')
        || host.contains(['%', '@'])
        || host.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(());
    }
    match IpAddr::from_str(host).ok() {
        Some(IpAddr::V4(address)) => Ok(aos_hub_db::db::InboundEndpointHost::Ipv4(
            address.octets().to_vec(),
        )),
        Some(IpAddr::V6(address)) => {
            if address.to_ipv4_mapped().is_some() {
                return Err(());
            }
            Ok(aos_hub_db::db::InboundEndpointHost::Ipv6(
                address.octets().to_vec(),
            ))
        }
        None => match url::Host::parse(host).map_err(|_| ())? {
            url::Host::Domain(domain) if !domain.is_empty() => {
                Ok(aos_hub_db::db::InboundEndpointHost::Domain(domain))
            }
            _ => Err(()),
        },
    }
}

/// Extracts and canonicalizes the host from an already authenticated authority.
///
/// # Errors
///
/// Returns an error for malformed, noncanonical, or userinfo-bearing authorities.
#[allow(clippy::result_unit_err)]
pub fn attested_authority_host(authority: &str) -> Result<aos_hub_db::db::InboundEndpointHost, ()> {
    let authority = authority
        .parse::<axum::http::uri::Authority>()
        .map_err(|_| ())?;
    if authority.as_str().contains('@') {
        return Err(());
    }
    canonical_endpoint_host(authority.host())
}

/// Parses request authority using only actual listener evidence.
pub(super) fn request_endpoint(
    request: &Request,
) -> Result<Option<(aos_hub_db::db::InboundEndpointHost, u16, String, String)>, ()> {
    let Some(evidence) = request.extensions().get::<VerifiedTransport>().cloned() else {
        return Ok(None);
    };
    let default_port = match evidence.scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Err(()),
    };
    let uri_authority = request.uri().authority().cloned();
    let host_authority = request
        .headers()
        .get(header::HOST)
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()?
        .map(|value| value.parse().map_err(|_| ()))
        .transpose()?;
    let Some(authority) = uri_authority.as_ref().or(host_authority.as_ref()) else {
        return Ok(None);
    };
    let parse_authority = |authority: &axum::http::uri::Authority| {
        if authority.as_str().contains('@') {
            return Err(());
        }
        Ok((
            canonical_endpoint_host(authority.host())?,
            authority.port_u16().unwrap_or(default_port),
        ))
    };
    let (host, port) = parse_authority(authority)?;
    if let (Some(uri), Some(header)) = (uri_authority.as_ref(), host_authority.as_ref())
        && parse_authority(uri)? != parse_authority(header)?
    {
        return Err(());
    }
    if evidence.scheme == "https" && evidence.tls_identity.as_ref() != Some(&host) {
        return Err(());
    }
    Ok(Some((host, port, evidence.scheme, evidence.ingress_kind)))
}

/// Whether a route-relative path is the route's own human browse namespace.
///
/// Matches the paths [`serve_resolved_delivery`] maps onto its surface's
/// browse pages: the surface root and the reserved `-` segment. Any other Web
/// path under a route can only name a different surface's page or nothing.
pub(super) fn is_route_browse_path(surface_path: &str) -> bool {
    surface_path.is_empty() || surface_path == "-" || surface_path.starts_with("-/")
}

/// Admits a request to the control-plane router with its host's route table.
///
/// Browse pages read the attached [`HostRoutes`] to report which registries
/// this host delivers, from the same enabled-route rows dispatch just matched.
fn admit_to_control_plane(
    mut request: Request,
    routes: &[aos_hub_db::db::InboundRouteRecord],
) -> Request {
    request
        .extensions_mut()
        .insert(HostRoutes::from_inbound(routes));
    request
}

/// Strips a route base path on a segment boundary.
pub(super) fn strip_route_base_path<'a>(base_path: &str, request_path: &'a str) -> Option<&'a str> {
    let base = base_path.trim_start_matches('/');
    let path = request_path.trim_start_matches('/');
    if base.is_empty() {
        return Some(path);
    }
    match path.strip_prefix(base) {
        Some("") => Some(""),
        Some(rest) if rest.starts_with('/') && rest.len() > 1 => Some(&rest[1..]),
        _ => None,
    }
}

/// Checks an authenticated hybrid authority against the configured control origin.
///
/// Native's listener Host may name its private origin. Only the authenticated
/// public authority is compared using the same canonical control URL rules as
/// delivery routing.
///
/// # Errors
///
/// Returns an error when either origin is malformed or noncanonical.
#[allow(clippy::result_unit_err)]
pub fn hybrid_control_authority_matches(external_url: &str, authority: &str) -> Result<bool, ()> {
    let expected = configured_control_authority(external_url)?;
    let actual = configured_control_authority(&format!("https://{authority}"))?;
    Ok(actual == expected)
}

/// Whether `raw_path` carries an OCI Distribution v1.1 spec trailing slash.
///
/// Standard OCI Distribution clients require a trailing slash for `/v2/`
/// and `/v2/<name>/blobs/uploads/`.
fn is_oci_spec_trailing_slash(raw_path: &str) -> bool {
    raw_path == "/v2/" || (raw_path.starts_with("/v2/") && raw_path.ends_with("/blobs/uploads/"))
}

/// Canonicalizes a request path while preserving OCI Distribution v1.1
/// trailing slashes (`/v2/` and `/v2/<name>/blobs/uploads/`).
///
/// The non-slash prefix is still validated under [`canonical_request_path`],
/// rejecting double slashes, percent-encoded ASCII, dot segments, and every
/// other non-root trailing slash.
fn canonical_oci_request_path(raw_path: &str) -> Result<String, ()> {
    if is_oci_spec_trailing_slash(raw_path) {
        let trimmed = raw_path.strip_suffix('/').unwrap_or(raw_path);
        let mut path = canonical_request_path(trimmed)?;
        path.push('/');
        Ok(path)
    } else {
        canonical_request_path(raw_path)
    }
}

/// Resolves the exact OCI path for pre-body hybrid ingress classification.
///
/// Callers supply an already authenticated public authority. This applies the
/// same canonical path, instance-OCI-route precedence, and most-specific route
/// selection as delivery dispatch; it does not authorize a repository
/// operation or replace the later router.
///
/// # Errors
///
/// Returns an error for invalid authority/path, a database failure, or an
/// OCI-shaped route that does not admit OCI or has an invalid Distribution path.
#[allow(clippy::result_unit_err)]
pub async fn resolve_hybrid_oci_path(
    db: &aos_hub_db::db::Database,
    authority: &str,
    path: &str,
) -> Result<Option<crate::oci::OciRequest>, ()> {
    let authority = authority
        .parse::<axum::http::uri::Authority>()
        .map_err(|_| ())?;
    let host = attested_authority_host(authority.as_str())?;
    let port = authority.port_u16().unwrap_or(443);
    let path = canonical_oci_request_path(path)?;

    // An enabled instance OCI route owns the host's `/v2` namespace ahead of
    // any registry-bound route, matching `rewrite_for_route`.
    let root_path = path.trim_start_matches('/');
    if (root_path == "v2" || root_path.starts_with("v2/"))
        && db
            .inbound_instance_oci_route(&host, port, "https", "layer7")
            .await
            .map_err(|_| ())?
            .is_some()
    {
        return crate::oci::parse_oci_path(root_path)
            .map(Some)
            .map_err(|_| ());
    }

    let routes = db
        .inbound_routes(&host, port, "https", "layer7")
        .await
        .map_err(|_| ())?;
    let Some((route, relative)) = routes.iter().find_map(|route| {
        strip_route_base_path(&route.base_path, &path).map(|relative| (route, relative))
    }) else {
        return Ok(None);
    };
    if relative != "v2" && !relative.starts_with("v2/") {
        return Ok(None);
    }
    if !route.serves_oci {
        return Err(());
    }
    crate::oci::parse_oci_path(relative)
        .map(Some)
        .map_err(|_| ())
}

pub(super) fn delivery_audience(
    surface: aos_hub_db::db::SurfaceTarget,
    path: &str,
) -> DeliveryAudience {
    let surface_kind = match surface {
        aos_hub_db::db::SurfaceTarget::Registry(_) => {
            aos_hub_model::delivery::DeliverySurfaceKind::Registry
        }
        aos_hub_db::db::SurfaceTarget::BinaryCache(_) => {
            aos_hub_model::delivery::DeliverySurfaceKind::BinaryCache
        }
    };
    match aos_hub_model::delivery::classify_capability(surface_kind, path) {
        aos_hub_model::delivery::DeliveryCapability::Oci => DeliveryAudience::Oci,
        aos_hub_model::delivery::DeliveryCapability::Git => DeliveryAudience::Git,
        aos_hub_model::delivery::DeliveryCapability::NixCache => DeliveryAudience::NixCache,
        aos_hub_model::delivery::DeliveryCapability::Web => DeliveryAudience::Web,
    }
}

pub(super) fn is_reserved_control_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    trimmed.is_empty()
        || (trimmed.split('/').any(|segment| segment == "-")
            && public_browse_delivery_path(trimmed).is_none())
        || registry_document_path(trimmed).is_some()
        || matches!(
            trimmed,
            ".well-known/aos-deployment"
                | "_assets"
                | "account"
                | "activate"
                | "auth"
                | "healthz"
                | "llms.txt"
                | "login"
                | "logout"
                | "metrics"
                | "robots.txt"
        )
        || trimmed.starts_with("_assets/")
        || trimmed.starts_with("account/")
        || trimmed.starts_with("activate/")
        || trimmed.starts_with("auth/")
        || trimmed.starts_with("login/")
        || trimmed.starts_with("logout/")
        || trimmed.starts_with("oauth2/")
        || trimmed.starts_with("aos.hub.v1.")
}

/// Returns the browse-relative path for a public, read-only `/-/` namespace.
pub(super) fn public_browse_delivery_path(path: &str) -> Option<&str> {
    let (slug, rest) = path.trim_start_matches('/').split_once("/-/")?;
    if slug.is_empty() {
        return None;
    }
    let root = rest.split('/').next().unwrap_or_default();
    matches!(
        root,
        "" | "abilities"
            | "api"
            | "channels"
            | "closure"
            | "containers"
            | "docs"
            | "health"
            | "images"
            | "objects"
            | "packages"
            | "releases"
    )
    .then_some(rest)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RegistryDocument {
    Robots,
    Llms,
}

/// Splits a registry-scoped crawler document from an arbitrarily nested slug.
pub(super) fn registry_document_path(path: &str) -> Option<(&str, RegistryDocument)> {
    let path = path.trim_start_matches('/');
    for (suffix, document) in [
        ("/robots.txt", RegistryDocument::Robots),
        ("/llms.txt", RegistryDocument::Llms),
    ] {
        if let Some(slug) = path
            .strip_suffix(suffix)
            .filter(|slug| slug.contains('/') && !slug.ends_with('/'))
        {
            return Some((slug, document));
        }
    }
    None
}

pub(super) async fn domain_probe_handler(
    State(state): State<SharedState>,
    Query(query): Query<DomainProbeQuery>,
    request: Request,
) -> Response {
    let svc = from_state(state);
    let Some((host, port, scheme, _ingress_kind)) = request_endpoint(&request).ok().flatten()
    else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    if scheme != "https" || port != 443 {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let aos_hub_db::db::InboundEndpointHost::Domain(host) = host else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    match svc
        .domain_probe_response(&host, &query.nonce, aos_hub_model::clock::now_unix_secs())
        .await
    {
        Ok(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(
                %host,
                error = %format!("{error:#}"),
                "domain probe responder rejected request"
            );
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Parses the configured external origin into its exact control-plane
/// `(host, port, scheme)` authority.
///
/// The configured value is deployment state, unlike `Host`, `Forwarded`, or
/// the request target. Requiring an origin (with no credentials, query,
/// fragment, or non-root path) keeps control-plane admission independent from
/// client-controlled forwarding metadata.
pub(super) fn configured_control_authority(
    external_url: &str,
) -> Result<(aos_hub_db::db::InboundEndpointHost, u16, String), ()> {
    let url = url::Url::parse(external_url).map_err(|_| ())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(());
    }
    let scheme = url.scheme().to_owned();
    let port = url.port_or_known_default().ok_or(())?;
    Ok((
        canonical_endpoint_host(url.host_str().ok_or(())?)?,
        port,
        scheme,
    ))
}

pub(super) async fn require_route_access(
    svc: &RpcService,
    route: &aos_hub_db::db::InboundRouteRecord,
    headers: HeaderMap,
    attestation: Option<crate::delivery_attestation::VerifiedIngressAssertion>,
) -> Result<(), RpcError> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .map(|value| {
            value.to_str().map(str::to_owned).map_err(|_| {
                RpcError::Unauthenticated("Authorization header is not valid ASCII".into())
            })
        })
        .transpose()?;
    let session_secret = crate::web::session::session_secret_from_headers(&headers);
    if let Some(attestation) = attestation.as_ref() {
        if !attestation_matches_route(attestation, route) {
            return Err(RpcError::PermissionDenied(
                "delivery assertion belongs to another route configuration".into(),
            ));
        }
        if !svc
            .db
            .claim_delivery_attestation_nonce(
                &route.id,
                &route.configuration_digest,
                &attestation.nonce_digest,
                attestation.expires_at,
                crate::delivery_attestation::delivery_attestation_now(),
            )
            .await
            .map_err(RpcError::internal)?
        {
            return Err(RpcError::PermissionDenied(
                "delivery assertion is stale or has already been used".into(),
            ));
        }
    }
    match route.access_policy_kind.as_str() {
        "public" => Ok(()),
        "hub_auth" => {
            if let Some(value) = authorization.as_deref() {
                svc.require_live_claims(Some(value)).await.map(|_| ())
            } else {
                let secret = session_secret.ok_or_else(|| {
                    RpcError::Unauthenticated("authentication is required".into())
                })?;
                match svc
                    .resolve_session_cached(&secret)
                    .await
                    .map_err(RpcError::internal)?
                {
                    Some(_) => Ok(()),
                    None => Err(RpcError::Unauthenticated(
                        "session is invalid or expired".into(),
                    )),
                }
            }
        }
        "private_network" => attestation
            .as_ref()
            .filter(|attestation| attested_access_matches_route(&attestation.access, route))
            .map(|_| ())
            .ok_or_else(|| {
                RpcError::PermissionDenied(
                    "private-network route assertion is missing or stale".into(),
                )
            }),
        "external_provider" => attestation
            .as_ref()
            .filter(|attestation| attested_access_matches_route(&attestation.access, route))
            .map(|_| ())
            .ok_or_else(|| {
                RpcError::PermissionDenied(
                    "external-provider route assertion is missing or stale".into(),
                )
            }),
        _ => Err(RpcError::PermissionDenied(
            "route access policy is not supported".into(),
        )),
    }
}

pub(super) fn attestation_matches_route(
    attestation: &crate::delivery_attestation::VerifiedIngressAssertion,
    route: &aos_hub_db::db::InboundRouteRecord,
) -> bool {
    attestation.route_id == route.id
        && attestation.route_configuration_digest == route.configuration_digest
}

pub(super) fn attested_access_matches_route(
    access: &VerifiedAccess,
    route: &aos_hub_db::db::InboundRouteRecord,
) -> bool {
    match route.access_policy_kind.as_str() {
        "private_network" => access.boundary.as_ref().is_some_and(|boundary| {
            route.access_boundary_id.as_deref() == Some(boundary.0.as_str())
                && route.access_boundary_revision == Some(boundary.1)
        }),
        "external_provider" => {
            access
                .external_provider
                .as_ref()
                .is_some_and(|(kind, resource, revision)| {
                    Some(kind) == route.external_provider_kind.as_ref()
                        && Some(resource) == route.external_provider_resource_id.as_ref()
                        && Some(revision) == route.external_provider_revision.as_ref()
                })
        }
        _ => false,
    }
}

/// Applies typed delivery-route dispatch to one incoming request.
///
/// The most-specific enabled route on the exact domain/IP endpoint wins.
/// Hub-proxy and Hub-redirect routes must have current healthy/degraded
/// endpoint, route, and access observations. A direct route that reaches Hub
/// is rejected with 421 Misdirected Request; it is never silently proxied.
///
/// On the exact control authority, reserved control paths, unmatched paths,
/// and Web paths the matched route does not serve as its own browse pages
/// continue to the control-plane router, carrying the host's enabled routes
/// as a [`HostRoutes`] extension. Every other authority still requires an
/// explicit route.
///
/// # Errors
///
/// Returns an early 404 for a disallowed route capability, 421 for a direct
/// route, 503 for an unready Hub route, or 400 for an invalid internal rewrite
/// URI.
#[allow(clippy::result_large_err)]
pub async fn rewrite_for_route(
    svc: &RpcService,
    mut request: Request,
) -> Result<Request, Response> {
    let endpoint = match request_endpoint(&request) {
        Ok(endpoint) => endpoint,
        Err(()) => return Err(StatusCode::BAD_REQUEST.into_response()),
    };
    let Some((host, port, scheme, ingress_kind)) = endpoint else {
        return Err(StatusCode::MISDIRECTED_REQUEST.into_response());
    };
    let control_authority = match configured_control_authority(&svc.external_url) {
        Ok(control) => control,
        Err(()) => return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    };
    let is_control_authority = control_authority == (host.clone(), port, scheme.clone());
    let routes = match svc
        .db
        .inbound_routes(&host, port, &scheme, &ingress_kind)
        .await
    {
        Ok(routes) => routes,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "loading inbound delivery routes failed");
            return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let host_is_delivery = if routes.is_empty() {
        match svc.db.endpoint_host_exists(&host).await {
            Ok(exists) => exists,
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        }
    } else {
        true
    };
    let raw_path = request.uri().path();
    // Standard OCI Distribution clients require a trailing slash for `/v2/`
    // and `/v2/<name>/blobs/uploads/`. Control-plane browse home links also
    // mount `/{slug}/` and `/{org}/{registry}/`. Validate their non-slash
    // prefixes under the same strict path rules while rejecting every other
    // non-root trailing slash.
    let request_path = if is_oci_spec_trailing_slash(raw_path) {
        match canonical_oci_request_path(raw_path) {
            Ok(path) => path,
            Err(()) => return Err(StatusCode::BAD_REQUEST.into_response()),
        }
    } else if raw_path.len() > 1 && raw_path.ends_with('/') {
        let trimmed = raw_path.strip_suffix('/').unwrap_or(raw_path);
        let Ok(canonical_trimmed) = canonical_request_path(trimmed) else {
            return Err(StatusCode::BAD_REQUEST.into_response());
        };
        if routes
            .iter()
            .any(|route| route.base_path == canonical_trimmed)
        {
            canonical_trimmed
        } else if routes.iter().any(|route| {
            !route.base_path.is_empty()
                && route.base_path != "/"
                && strip_route_base_path(&route.base_path, &canonical_trimmed).is_some()
        }) || canonical_trimmed.starts_with("/v2")
        {
            // Non-root trailing slashes inside a matched delivery route (or
            // non-spec `/v2/.../` paths) fail closed with 400 Bad Request.
            return Err(StatusCode::BAD_REQUEST.into_response());
        } else {
            let segment_count = canonical_trimmed
                .trim_start_matches('/')
                .split('/')
                .filter(|segment| !segment.is_empty())
                .count();
            let is_browse_marker_home = segment_count >= 2 && canonical_trimmed.ends_with("/-");
            if is_browse_marker_home || !is_reserved_control_path(&canonical_trimmed) {
                return if is_control_authority {
                    Ok(admit_to_control_plane(request, &routes))
                } else if host_is_delivery {
                    Err(StatusCode::NOT_FOUND.into_response())
                } else {
                    Err(StatusCode::MISDIRECTED_REQUEST.into_response())
                };
            }
            return if is_control_authority || host_is_delivery {
                Err(StatusCode::NOT_FOUND.into_response())
            } else {
                Err(StatusCode::MISDIRECTED_REQUEST.into_response())
            };
        }
    } else {
        match canonical_request_path(raw_path) {
            Ok(path) => path,
            Err(()) => return Err(StatusCode::BAD_REQUEST.into_response()),
        }
    };
    if request_path == DOMAIN_PROBE_PATH {
        return if scheme == "https" && port == 443 && host_is_delivery {
            Ok(request)
        } else {
            Err(StatusCode::MISDIRECTED_REQUEST.into_response())
        };
    }
    if is_reserved_control_path(&request_path) {
        return if is_control_authority {
            Ok(admit_to_control_plane(request, &routes))
        } else if host_is_delivery {
            Err(StatusCode::NOT_FOUND.into_response())
        } else {
            Err(StatusCode::MISDIRECTED_REQUEST.into_response())
        };
    }
    // An enabled instance OCI route owns the host's `/v2` namespace ahead of
    // any registry-bound root route, so a registry can be converted or retired
    // without a serving gap while both exist.
    let root_path = request_path.trim_start_matches('/');
    if root_path == "v2" || root_path.starts_with("v2/") {
        let instance_route = match svc
            .db
            .inbound_instance_oci_route(&host, port, &scheme, &ingress_kind)
            .await
        {
            Ok(route) => route,
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        };
        if let Some(route) = instance_route {
            return instance_oci::rewrite_for_instance_oci_route(
                svc, request, route, &host, port, &scheme, root_path,
            )
            .await;
        }
    }
    let Some((route, surface_path)) = routes.iter().find_map(|route| {
        strip_route_base_path(&route.base_path, &request_path).map(|path| (route, path))
    }) else {
        // The exact control authority may continue into its RPC, console, and
        // browse router. That router has no resource-slug byte fallback, so an
        // unmatched machine path becomes an ordinary 404. Every non-control
        // authority still requires an explicit route.
        return if is_control_authority {
            Ok(admit_to_control_plane(request, &routes))
        } else {
            Err(StatusCode::MISDIRECTED_REQUEST.into_response())
        };
    };
    let audience = delivery_audience(route.surface, surface_path);
    if audience == DeliveryAudience::Oci {
        let head = *request.method() == Method::HEAD;
        if !route.serves_oci {
            return Err(crate::oci::distribution_error_response(
                StatusCode::NOT_FOUND,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI Distribution is not enabled on this route",
                None,
                head,
            ));
        }
        let parsed = match crate::oci::parse_oci_path(surface_path) {
            Ok(parsed) => parsed,
            Err(crate::oci::OciPathError::InvalidReference) => {
                return Err(crate::oci::distribution_error_response(
                    StatusCode::BAD_REQUEST,
                    aos_oci_types::DistributionErrorCode::NameInvalid,
                    "invalid OCI repository, tag, or digest",
                    None,
                    head,
                ));
            }
            Err(crate::oci::OciPathError::Unknown) => {
                return Err(crate::oci::distribution_error_response(
                    StatusCode::NOT_FOUND,
                    aos_oci_types::DistributionErrorCode::Unsupported,
                    "unsupported Distribution endpoint",
                    None,
                    head,
                ));
            }
        };
        let aos_hub_db::db::SurfaceTarget::Registry(registry_id) = route.surface else {
            return Err(crate::oci::distribution_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI route target is unavailable",
                None,
                head,
            ));
        };
        if route.mode != "hub_proxy" {
            return Err(crate::oci::distribution_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI route mode is unsupported",
                None,
                head,
            ));
        }
        if !route.ready {
            return Err(crate::oci::distribution_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI route is temporarily unavailable",
                None,
                head,
            ));
        }
        if matches!(
            route.access_policy_kind.as_str(),
            "private_network" | "external_provider"
        ) {
            let access_headers = request.headers().clone();
            let attestation = request
                .extensions()
                .get::<crate::delivery_attestation::VerifiedIngressAssertion>()
                .cloned();
            if let Err(error) = require_route_access(svc, route, access_headers, attestation).await
            {
                let (status, code, message) = match error {
                    RpcError::Internal | RpcError::Unavailable(_) => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        aos_oci_types::DistributionErrorCode::Unsupported,
                        "OCI route access is temporarily unavailable",
                    ),
                    _ => (
                        StatusCode::FORBIDDEN,
                        aos_oci_types::DistributionErrorCode::Denied,
                        "OCI route access denied",
                    ),
                };
                return Err(crate::oci::distribution_error_response(
                    status, code, message, None, head,
                ));
            }
        }
        let authority = match crate::oci::canonical_service_authority(&scheme, &host, port) {
            Ok(authority) => authority,
            Err(_) => {
                return Err(crate::oci::distribution_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    aos_oci_types::DistributionErrorCode::Unsupported,
                    "OCI service authority is unavailable",
                    None,
                    head,
                ));
            }
        };
        if let Some(kv) = &svc.kv
            && let Ok(Some(registry)) = svc.db.registry_by_id(registry_id).await
            && let Err(error) = crate::oci::refresh_oci_route_projection(
                kv.as_ref(),
                &authority,
                &registry.stable_id,
            )
            .await
        {
            tracing::warn!(
                authority,
                registry_id,
                error = %format!("{error:#}"),
                "OCI route projection write-through failed"
            );
        }
        request
            .extensions_mut()
            .insert(crate::oci::ResolvedOciRoute {
                registry_id: Some(registry_id),
                authority,
                scheme: scheme.clone(),
                access_policy_kind: route.access_policy_kind.clone(),
                repository_prefix: None,
                request: parsed,
            });
        let mut rewritten = "/_aos-internal/delivery".to_owned();
        if let Some(query) = request.uri().query() {
            rewritten.push('?');
            rewritten.push_str(query);
        }
        return match Uri::try_from(rewritten) {
            Ok(uri) => {
                *request.uri_mut() = uri;
                Ok(request)
            }
            Err(_) => Err(crate::oci::distribution_error_response(
                StatusCode::BAD_REQUEST,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI request routing failed",
                None,
                head,
            )),
        };
    }
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return Err((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response());
    }
    let serves = match audience {
        DeliveryAudience::Oci => route.serves_oci,
        DeliveryAudience::Git => route.serves_git,
        DeliveryAudience::NixCache => route.serves_cache,
        DeliveryAudience::Web => route.serves_web,
    };
    // On the exact control authority, a matched route owns only the Web pages
    // it actually serves for its own surface. An ancestor route (every OCI
    // route sits at the root and never serves Web) must not turn another
    // registry's browse pages into a 404, and a route without Web leaves its
    // registry's pages to the control router. That router applies the browse
    // visibility matrix, so absent and hidden registries still 404 there.
    if is_control_authority
        && audience == DeliveryAudience::Web
        && !(serves && is_route_browse_path(surface_path))
    {
        return Ok(admit_to_control_plane(request, &routes));
    }
    if !serves {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let access_headers = request.headers().clone();
    let attestation = request
        .extensions()
        .get::<crate::delivery_attestation::VerifiedIngressAssertion>()
        .cloned();
    let attested = attestation.is_some();
    let verified_local_boundary = attestation
        .as_ref()
        .and_then(|value| value.access.boundary.clone());
    // Browser reads apply the registry visibility matrix in `browse_dispatch`:
    // hidden registries deliberately look absent instead of issuing an
    // authentication challenge. Keep transport-attested route boundaries here,
    // while allowing public and hub-auth Web routes to reach that finer-grained
    // registry authorization layer.
    let browse_namespace = surface_path == "-" || surface_path.starts_with("-/");
    let browse_authorizes_registry = audience == DeliveryAudience::Web
        && browse_namespace
        && matches!(route.access_policy_kind.as_str(), "public" | "hub_auth");
    if !browse_authorizes_registry
        && let Err(error) = require_route_access(svc, route, access_headers, attestation).await
    {
        return Err(error_response(&error));
    }
    if route.mode == "direct" {
        return Err(StatusCode::MISDIRECTED_REQUEST.into_response());
    }
    if !route.ready {
        return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    request.extensions_mut().insert(ResolvedRoute {
        route: route.clone(),
        surface_path: surface_path.to_owned(),
        audience,
        attested,
        verified_local_boundary,
        scheme: Some(scheme),
    });
    let mut rewritten = "/_aos-internal/delivery".to_owned();
    if let Some(query) = request.uri().query() {
        rewritten.push('?');
        rewritten.push_str(query);
    }
    match Uri::try_from(rewritten) {
        Ok(uri) => *request.uri_mut() = uri,
        Err(_) => return Err(StatusCode::BAD_REQUEST.into_response()),
    }
    Ok(request)
}

/// Serves a route that has already passed exact transport/path/access checks.
pub(super) async fn serve_resolved_delivery(
    svc: Arc<RpcService>,
    method: axum::http::Method,
    headers: HeaderMap,
    resolved: ResolvedRoute,
    query: Option<String>,
) -> Response {
    let auth = auth_header(&headers);
    let session_secret = crate::web::session::session_secret_from_headers(&headers);
    let authorization = match (auth.as_deref(), session_secret.as_deref()) {
        (Some(auth), _) => ReadAuthorization::AuthorizationHeader(Some(auth)),
        (None, Some(secret)) => ReadAuthorization::SessionCookie(secret),
        (None, None) => ReadAuthorization::AuthorizationHeader(None),
    };
    let placement_selection = aos_hub_db::db::RoutePlacementSelection {
        placement_id: resolved.route.placement_id,
        placement_policy_revision_id: resolved.route.placement_policy_revision_id.clone(),
        verified_local_boundary: resolved.verified_local_boundary.clone(),
    };
    if resolved.route.mode == "hub_redirect" {
        return serve_hub_redirect(
            svc,
            method,
            headers,
            resolved,
            query,
            authorization,
            &placement_selection,
        )
        .await;
    }

    let route_allows_shared_cache =
        resolved.route.access_policy_kind == "public" && !resolved.attested;

    if resolved.audience == DeliveryAudience::Web {
        let browse_path = resolved
            .surface_path
            .strip_prefix("-/")
            .or_else(|| (resolved.surface_path == "-").then_some(""))
            .unwrap_or(&resolved.surface_path);
        let response = browse_dispatch(
            svc,
            headers,
            resolved.route.target_slug,
            browse_path.to_owned(),
            query,
            None,
        )
        .await;
        return if route_allows_shared_cache {
            response
        } else {
            private_control_response(response)
        };
    }
    match resolved.route.surface {
        aos_hub_db::db::SurfaceTarget::Registry(registry_id) => {
            let registry = match svc.db.registry_by_id(registry_id).await {
                Ok(Some(registry)) => registry,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
            let now = match aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(
                aos_hub_model::clock::now_unix_secs(),
            ) {
                Ok(now) => now,
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
            let image_request = crate::image_http::ImageHttpRequest {
                method: if method == axum::http::Method::HEAD {
                    aos_hub_model::delivery_http::DeliveryMethod::Head
                } else {
                    aos_hub_model::delivery_http::DeliveryMethod::Get
                },
                range: headers.get(header::RANGE).map(HeaderValue::as_bytes),
                if_match: headers.get(header::IF_MATCH).map(HeaderValue::as_bytes),
                if_unmodified_since: headers
                    .get(header::IF_UNMODIFIED_SINCE)
                    .map(HeaderValue::as_bytes),
                if_none_match: headers
                    .get(header::IF_NONE_MATCH)
                    .map(HeaderValue::as_bytes),
                if_modified_since: headers
                    .get(header::IF_MODIFIED_SINCE)
                    .map(HeaderValue::as_bytes),
                if_range: headers.get(header::IF_RANGE).map(HeaderValue::as_bytes),
                now,
            };
            match svc
                .registry_serve_with_cache_policy(
                    authorization,
                    &registry,
                    &resolved.surface_path,
                    image_request,
                    route_allows_shared_cache,
                    Some(&placement_selection),
                )
                .await
            {
                Ok(RegistryServeOutcome::Response(response)) => response,
                Ok(RegistryServeOutcome::NotFound) => StatusCode::NOT_FOUND.into_response(),
                Err(error) => error_response(&error),
            }
        }
        aos_hub_db::db::SurfaceTarget::BinaryCache(cache_id) => {
            let cache = match svc.db.binary_cache_by_id(cache_id).await {
                Ok(Some(cache)) => cache,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
            match svc
                .cache_serve_with_cache_policy(
                    authorization,
                    &cache,
                    &resolved.surface_path,
                    headers
                        .get(header::RANGE)
                        .and_then(|value| value.to_str().ok()),
                    route_allows_shared_cache,
                    Some(&placement_selection),
                )
                .await
            {
                Ok(Some(response)) => response,
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(error) => error_response(&error),
            }
        }
    }
}

/// Evaluates preconditions, boundary confinement, presence, placement policy,
/// HTTPS scheme, and exact HTTP method scoping for a `hub_redirect` route.
async fn serve_hub_redirect(
    svc: Arc<RpcService>,
    method: axum::http::Method,
    headers: HeaderMap,
    resolved: ResolvedRoute,
    query: Option<String>,
    authorization: ReadAuthorization<'_>,
    placement_selection: &aos_hub_db::db::RoutePlacementSelection,
) -> Response {
    use aos_hub_model::delivery_http::DeliveryMethod;

    // Enforce inbound HTTPS at request time when the listener scheme is known,
    // so short-lived presigned bearer URLs are never returned over cleartext.
    if resolved
        .scheme
        .as_deref()
        .is_some_and(|scheme| !scheme.eq_ignore_ascii_case("https"))
    {
        return private_control_response(StatusCode::FORBIDDEN.into_response());
    }

    // A temporary bearer URL cannot enforce external-provider or unconfined
    // private-network boundaries after leaving the Hub.
    if !matches!(
        resolved.route.access_policy_kind.as_str(),
        "public" | "hub_auth"
    ) {
        return private_control_response(StatusCode::FORBIDDEN.into_response());
    }
    if let Err(error) = svc
        .authorize_delivery_surface_read(authorization, resolved.route.surface)
        .await
    {
        return error_response(&error);
    }
    if resolved.audience == DeliveryAudience::Web {
        let browse_path = resolved
            .surface_path
            .strip_prefix("-/")
            .or_else(|| (resolved.surface_path == "-").then_some(""))
            .unwrap_or(&resolved.surface_path);
        let response = browse_dispatch(
            svc,
            headers,
            resolved.route.target_slug,
            browse_path.to_owned(),
            query,
            None,
        )
        .await;
        return private_control_response(response);
    }
    let delivery_method = match method {
        axum::http::Method::GET => DeliveryMethod::Get,
        axum::http::Method::HEAD => DeliveryMethod::Head,
        _ => {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD")],
            )
                .into_response();
        }
    };

    // Signed system images must always pass signed-release, snapshot, and hash
    // verification (`serve_signed_image_object`) rather than presigning raw S3
    // keys directly.
    if resolved.surface_path.starts_with("images/")
        && let aos_hub_db::db::SurfaceTarget::Registry(registry_id) = resolved.route.surface
    {
        let registry = match svc.db.registry_by_id(registry_id).await {
            Ok(Some(registry)) => registry,
            Ok(None) => return private_control_response(StatusCode::NOT_FOUND.into_response()),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        let now = match aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(
            aos_hub_model::clock::now_unix_secs(),
        ) {
            Ok(now) => now,
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        let image_request = crate::image_http::ImageHttpRequest {
            method: delivery_method,
            range: headers.get(header::RANGE).map(HeaderValue::as_bytes),
            if_match: headers.get(header::IF_MATCH).map(HeaderValue::as_bytes),
            if_unmodified_since: headers
                .get(header::IF_UNMODIFIED_SINCE)
                .map(HeaderValue::as_bytes),
            if_none_match: headers
                .get(header::IF_NONE_MATCH)
                .map(HeaderValue::as_bytes),
            if_modified_since: headers
                .get(header::IF_MODIFIED_SINCE)
                .map(HeaderValue::as_bytes),
            if_range: headers.get(header::IF_RANGE).map(HeaderValue::as_bytes),
            now,
        };
        return match svc
            .registry_serve_with_cache_policy(
                authorization,
                &registry,
                &resolved.surface_path,
                image_request,
                false,
                Some(placement_selection),
            )
            .await
        {
            Ok(RegistryServeOutcome::Response(response)) => response,
            Ok(RegistryServeOutcome::NotFound) => {
                private_control_response(StatusCode::NOT_FOUND.into_response())
            }
            Err(error) => error_response(&error),
        };
    }

    // `nix-cache-info` is hub-generated rather than stored on an S3 origin.
    if resolved.surface_path == "nix-cache-info"
        && let aos_hub_db::db::SurfaceTarget::BinaryCache(cache_id) = resolved.route.surface
    {
        let cache = match svc.db.binary_cache_by_id(cache_id).await {
            Ok(Some(cache)) => cache,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        return match svc
            .cache_serve_with_cache_policy(
                authorization,
                &cache,
                &resolved.surface_path,
                None,
                false,
                Some(placement_selection),
            )
            .await
        {
            Ok(Some(response)) => response,
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(error) => error_response(&error),
        };
    }

    let requirement =
        crate::placement_read::requirement_for_path(resolved.route.surface, &resolved.surface_path);
    let plan = match svc
        .db
        .readable_surface_placements_for_route(
            resolved.route.surface,
            requirement,
            Some(&resolved.surface_path),
            Some(placement_selection),
        )
        .await
    {
        Ok(plan) => plan,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if !plan.has_configured_placements {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if plan.candidates.is_empty() {
        return if plan.miss_is_inconsistent {
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        } else {
            private_control_response(StatusCode::NOT_FOUND.into_response())
        };
    }

    let now_secs = aos_hub_model::clock::now_unix_secs();
    let surface_object = match svc
        .db
        .surface_object_named(resolved.route.surface, &resolved.surface_path)
        .await
    {
        Ok(object) => object,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let active_object = surface_object
        .as_ref()
        .filter(|object| object.lifecycle_state == "active");
    if has_redirect_preconditions(&headers) {
        let Some(object) = active_object else {
            return private_control_response(StatusCode::SERVICE_UNAVAILABLE.into_response());
        };
        match evaluate_redirect_preconditions(&headers, delivery_method, object, now_secs) {
            Ok(Some(terminal)) => return terminal,
            Ok(None) => {}
            Err(()) => {
                return private_control_response(StatusCode::SERVICE_UNAVAILABLE.into_response());
            }
        }
    }

    for placement in &plan.candidates {
        match svc
            .presign_surface_read_for_method(
                placement,
                &resolved.surface_path,
                delivery_method,
                now_secs,
            )
            .await
        {
            Ok(Some(location)) => {
                let is_https =
                    url::Url::parse(&location).is_ok_and(|parsed| parsed.scheme() == "https");
                if !is_https {
                    return private_control_response(StatusCode::BAD_GATEWAY.into_response());
                }
                return (
                    StatusCode::TEMPORARY_REDIRECT,
                    [
                        (header::LOCATION, location),
                        (header::CACHE_CONTROL, "private, no-store".to_owned()),
                        (header::REFERRER_POLICY, "no-referrer".to_owned()),
                        (header::VARY, "Authorization, Cookie".to_owned()),
                    ],
                )
                    .into_response();
            }
            Ok(None) => continue,
            Err(_) => {
                return private_control_response(StatusCode::BAD_GATEWAY.into_response());
            }
        }
    }
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

fn has_redirect_preconditions(headers: &HeaderMap) -> bool {
    [
        header::IF_MATCH,
        header::IF_NONE_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_MODIFIED_SINCE,
        header::IF_RANGE,
        header::RANGE,
    ]
    .iter()
    .any(|name| headers.contains_key(name))
}

fn combine_list_header_bytes(headers: &HeaderMap, name: header::HeaderName) -> Option<Vec<u8>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    let mut combined = first.as_bytes().to_vec();
    for value in values {
        combined.extend_from_slice(b", ");
        combined.extend_from_slice(value.as_bytes());
    }
    Some(combined)
}

fn single_header_value(
    headers: &HeaderMap,
    name: header::HeaderName,
) -> Result<Option<&HeaderValue>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    Ok(Some(first))
}

/// Evaluates RFC 9110 conditional and range headers against inventoried object
/// metadata before issuing a `307` redirect.
///
/// Returns `Ok(Some(response))` for terminal `304`, `412`, `416`, or `400`
/// outcomes so the Hub answers them directly without minting a redirect URL,
/// `Ok(None)` when the redirect may proceed, and `Err(())` when object metadata
/// is incomplete so the caller fails closed instead of minting an unchecked
/// redirect.
fn evaluate_redirect_preconditions(
    headers: &HeaderMap,
    method: aos_hub_model::delivery_http::DeliveryMethod,
    object: &aos_hub_db::db::SurfaceObjectRecord,
    now_secs: i64,
) -> Result<Option<Response>, ()> {
    use aos_hub_model::delivery_http::{
        ContentMutability, EntityTag, EntityTagCondition, HttpTimestamp, IfRangeCondition,
        LastModifiedValidator, RequestDecision, RequestPreconditions, SingleByteRange,
        VerifiedRepresentation, evaluate_verified_representation,
    };

    let size = u64::try_from(object.size.ok_or(())?).map_err(|_| ())?;
    let raw_hash = object.content_hash.as_deref().ok_or(())?;
    let quoted_etag = if raw_hash.starts_with('"') && raw_hash.ends_with('"') {
        raw_hash.to_owned()
    } else {
        format!("\"{raw_hash}\"")
    };
    let etag = EntityTag::parse(&quoted_etag).map_err(|_| ())?;
    let now = HttpTimestamp::from_unix_seconds(now_secs).map_err(|_| ())?;
    let mutability = if object.object_kind == "immutable" {
        ContentMutability::Immutable
    } else {
        ContentMutability::Mutable
    };
    let last_modified = HttpTimestamp::from_unix_seconds(object.updated_at)
        .ok()
        .map(|ts| LastModifiedValidator::new(ts, mutability == ContentMutability::Immutable));
    let representation = VerifiedRepresentation::new(
        size,
        etag.clone(),
        last_modified,
        aos_hub_model::keymap::content_type(&object.object_key).to_owned(),
        mutability,
    )
    .map_err(|_| ())?;

    let if_match = match combine_list_header_bytes(headers, header::IF_MATCH)
        .map(|v| EntityTagCondition::parse_bytes(&v))
        .transpose()
    {
        Ok(value) => value,
        Err(_) => {
            return Ok(Some(private_control_response(
                StatusCode::BAD_REQUEST.into_response(),
            )));
        }
    };
    let if_none_match = match combine_list_header_bytes(headers, header::IF_NONE_MATCH)
        .map(|v| EntityTagCondition::parse_bytes(&v))
        .transpose()
    {
        Ok(value) => value,
        Err(_) => {
            return Ok(Some(private_control_response(
                StatusCode::BAD_REQUEST.into_response(),
            )));
        }
    };
    let parse_single_date = |name: header::HeaderName| -> Result<Option<HttpTimestamp>, ()> {
        let Some(value) = single_header_value(headers, name)? else {
            return Ok(None);
        };
        Ok(value
            .to_str()
            .ok()
            .and_then(|v| HttpTimestamp::parse_http_date(v, now).ok()))
    };
    let Ok(if_unmodified_since) = parse_single_date(header::IF_UNMODIFIED_SINCE) else {
        return Ok(Some(private_control_response(
            StatusCode::BAD_REQUEST.into_response(),
        )));
    };
    let Ok(if_modified_since) = parse_single_date(header::IF_MODIFIED_SINCE) else {
        return Ok(Some(private_control_response(
            StatusCode::BAD_REQUEST.into_response(),
        )));
    };
    let Ok(if_range_header) = single_header_value(headers, header::IF_RANGE) else {
        return Ok(Some(private_control_response(
            StatusCode::BAD_REQUEST.into_response(),
        )));
    };
    let (if_range, if_range_valid) = match if_range_header {
        None => (None, true),
        Some(value) => {
            if let Ok(tag) = EntityTag::parse_bytes(value.as_bytes()) {
                (Some(IfRangeCondition::EntityTag(tag)), true)
            } else if let Ok(text) = value.to_str()
                && let Ok(date) = HttpTimestamp::parse_http_date(text, now)
            {
                (Some(IfRangeCondition::Date(date)), true)
            } else {
                (None, false)
            }
        }
    };
    let preconditions = RequestPreconditions::new(
        if_match,
        if_unmodified_since,
        if_none_match,
        if_modified_since,
        if_range,
    )
    .map_err(|_| ())?;
    let Ok(range_header) = single_header_value(headers, header::RANGE) else {
        return Ok(Some(private_control_response(
            StatusCode::BAD_REQUEST.into_response(),
        )));
    };
    let range = match range_header {
        None => None,
        Some(value) => match value
            .to_str()
            .ok()
            .and_then(|text| SingleByteRange::parse(text).ok())
        {
            Some(parsed) => Some(parsed),
            None => {
                return Ok(Some(private_control_response(
                    StatusCode::BAD_REQUEST.into_response(),
                )));
            }
        },
    };
    // RFC 9110 requires an invalid If-Range to make the Range field ineffective.
    let effective_range = if if_range_valid { range } else { None };

    match evaluate_verified_representation(method, &preconditions, effective_range, &representation)
    {
        RequestDecision::NotModified => {
            let mut response = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(value) = HeaderValue::from_bytes(&etag.to_header_bytes()) {
                response.headers_mut().insert(header::ETAG, value);
            }
            Ok(Some(private_control_response(response)))
        }
        RequestDecision::PreconditionFailed => Ok(Some(private_control_response(
            StatusCode::PRECONDITION_FAILED.into_response(),
        ))),
        RequestDecision::RangeNotSatisfiable { complete_length } => {
            let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            response
                .headers_mut()
                .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{complete_length}")) {
                response.headers_mut().insert(header::CONTENT_RANGE, value);
            }
            Ok(Some(private_control_response(response)))
        }
        RequestDecision::ServeFull { .. }
        | RequestDecision::ServePartial { .. }
        | RequestDecision::NotFound => Ok(None),
    }
}

/// Serves immutable signed-image bytes through the Hub control origin.
///
/// Private image resolutions use this same-origin path so browsers can present
/// their host-only session cookie and CLI clients can present the bearer they
/// used for discovery. Public resolutions remain free to select a CDN-backed
/// route advertisement.
pub(super) async fn serve_control_image(
    svc: Arc<RpcService>,
    method: Method,
    headers: HeaderMap,
    registry_id: i64,
    path: String,
) -> Response {
    let is_canonical_release_image =
        aos_registry_format::manifest::parse_canonical_release_image_object_key(&path).is_ok();
    if !path.starts_with("images/") && !is_canonical_release_image {
        return private_control_response(StatusCode::NOT_FOUND.into_response());
    }
    let registry = match svc.db.registry_by_id(registry_id).await {
        Ok(Some(registry)) => registry,
        Ok(None) => return private_control_response(StatusCode::NOT_FOUND.into_response()),
        Err(_) => {
            return private_control_response(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let private = registry.visibility != "public";
    let now = match aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(
        aos_hub_model::clock::now_unix_secs(),
    ) {
        Ok(now) => now,
        Err(_) => {
            let response = StatusCode::SERVICE_UNAVAILABLE.into_response();
            return if private {
                private_control_response(response)
            } else {
                response
            };
        }
    };
    let auth_header = auth_header(&headers);
    let session_secret = crate::web::session::session_secret_from_headers(&headers);
    let authorization = match (auth_header.as_deref(), session_secret.as_deref()) {
        (Some(auth), _) => ReadAuthorization::AuthorizationHeader(Some(auth)),
        (None, Some(secret)) => ReadAuthorization::SessionCookie(secret),
        (None, None) => ReadAuthorization::AuthorizationHeader(None),
    };
    let request = crate::image_http::ImageHttpRequest {
        method: if method == Method::HEAD {
            aos_hub_model::delivery_http::DeliveryMethod::Head
        } else {
            aos_hub_model::delivery_http::DeliveryMethod::Get
        },
        range: headers.get(header::RANGE).map(HeaderValue::as_bytes),
        if_match: headers.get(header::IF_MATCH).map(HeaderValue::as_bytes),
        if_unmodified_since: headers
            .get(header::IF_UNMODIFIED_SINCE)
            .map(HeaderValue::as_bytes),
        if_none_match: headers
            .get(header::IF_NONE_MATCH)
            .map(HeaderValue::as_bytes),
        if_modified_since: headers
            .get(header::IF_MODIFIED_SINCE)
            .map(HeaderValue::as_bytes),
        if_range: headers.get(header::IF_RANGE).map(HeaderValue::as_bytes),
        now,
    };
    let response = match svc
        .serve_control_signed_image(authorization, &registry, &path, request)
        .await
    {
        Ok(RegistryServeOutcome::Response(response)) => response,
        Ok(RegistryServeOutcome::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => error_response(&error),
    };
    if private {
        private_control_response(response)
    } else {
        response
    }
}

pub(super) fn private_control_response(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Authorization, Cookie"),
    );
    response
}

async fn resolved_delivery_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let method = request.method().clone();
    if let Some(resolved) = request
        .extensions()
        .get::<crate::oci::ResolvedOciRoute>()
        .cloned()
    {
        let query = request.uri().query().map(str::to_owned);
        let body = request.into_body();
        return from_state(state)
            .serve_oci(resolved, method, headers, query.as_deref(), body)
            .await;
    }
    let Some(resolved) = request.extensions().get::<ResolvedRoute>().cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let query = request.uri().query().map(str::to_owned);
    serve_resolved_delivery(from_state(state), method, headers, resolved, query).await
}

/// Bridges an explicitly admitted internal delivery method to the shared handler.
///
/// The route remains private because typed dispatch must attach a resolved route
/// extension before the handler will serve it. Listing the Distribution methods
/// here keeps the native transport boundary auditable rather than accepting any
/// method on the reserved internal path.
pub(super) async fn internal_delivery_handler(
    state: State<SharedState>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    send_bridge(resolved_delivery_handler(state, headers, request)).await
}

/// Runs typed delivery-route rewriting before native router dispatch.
///
/// Native-only: `axum::middleware::from_fn` requires a `Send` future, which the
/// Worker's `!Send` services cannot satisfy — the Worker instead calls
/// [`rewrite_for_route`] directly from its request bridge.
#[cfg(not(target_arch = "wasm32"))]
async fn dispatch_route(
    svc: Arc<RpcService>,
    verifier: Option<Arc<crate::delivery_attestation::IngressAssertionVerifier>>,
    default_transport: VerifiedTransport,
    request: Request,
    next: Next,
) -> Response {
    let mut request = match apply_delivery_attestation(
        request,
        verifier.as_deref(),
        crate::delivery_attestation::delivery_attestation_now(),
    ) {
        Ok(request) => request,
        Err(response) => return response,
    };
    if request.extensions().get::<VerifiedTransport>().is_none() {
        request.extensions_mut().insert(default_transport);
    }
    // Hybrid handlers issue signed delivery grants for bulk reads; their
    // surface provider rejects origin-side object streaming.
    match rewrite_for_route(&svc, request).await {
        Ok(request) => next.run(request).await,
        Err(response) => response,
    }
}

/// Wraps `router` with typed domain/IP endpoint and delivery-route dispatch.
///
/// Both shells apply this to their outermost router: the Worker over the shared
/// [`router`], the native hub over its merged router (which carries its own
/// typed delivery handler). The middleware captures `service` directly, so it composes
/// regardless of the wrapped router's axum state type.
///
/// Native-only (see `dispatch_route`); the Worker bridges
/// [`rewrite_for_route`] directly.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_route_dispatch(
    router: Router,
    service: Arc<RpcService>,
    verifier: Option<Arc<crate::delivery_attestation::IngressAssertionVerifier>>,
) -> Router {
    with_route_dispatch_transport(
        router,
        service,
        verifier,
        VerifiedTransport {
            scheme: "http".to_owned(),
            ingress_kind: "hub".to_owned(),
            tls_identity: None,
        },
    )
}

/// Wraps `router` with route dispatch using listener-authenticated transport facts.
///
/// Native TLS listeners use this entry point only after completing the TLS
/// handshake and enforcing the configured SNI identity. Plain listeners use
/// [`with_route_dispatch`].
#[cfg(not(target_arch = "wasm32"))]
pub fn with_route_dispatch_transport(
    router: Router,
    service: Arc<RpcService>,
    verifier: Option<Arc<crate::delivery_attestation::IngressAssertionVerifier>>,
    default_transport: VerifiedTransport,
) -> Router {
    // The middleware must run *before* routing so its URI rewrite changes which
    // route matches. `Router::layer` runs *after* routing, so instead the inner
    // router becomes the fallback of a fresh outer router carrying the
    // middleware: the rewrite lands between the outer pass (always falls through)
    // and the inner router's routing, which then matches the rewritten path.
    Router::new()
        .fallback_service(router)
        .layer(axum::middleware::from_fn(move |request, next| {
            let svc = Arc::clone(&service);
            let verifier = verifier.as_ref().map(Arc::clone);
            let transport = default_transport.clone();
            async move { dispatch_route(svc, verifier, transport, request, next).await }
        }))
}
