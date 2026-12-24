//! OCI Distribution request, authority, challenge, and token contracts.
//!
//! Delivery authorities are resolved to an AOS registry before this module is
//! invoked. Repository names are then parsed from the canonical raw path and
//! remain local to that registry. Private requests authorize the exact
//! repository before any tag, manifest, or blob lookup, preventing digest
//! probing across repositories that share registry-wide CAS bytes.

pub mod namespace;
mod upload;

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use upload::parse_start_query;

pub use upload::observations::{
    HybridOciUploadControlObservation, decode_hybrid_oci_upload_control_observation,
};
pub use upload::{OciRecoverySummary, recover_expired_oci_work};

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use aos_oci_types::{
    Annotations, DistributionError, DistributionErrorCode, DistributionErrorEnvelope, ImageIndex,
    ManifestReference, MediaType, RepositoryName, Sha256Digest, Tag, to_canonical_json,
};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::oci_http::OciAccess;
use crate::oci_http::OciHttpMetadata;
use crate::oci_http::OciHttpRequest;
use crate::placement_read::PlacementReadOutcome;
use crate::service::RpcError;
use crate::service::RpcService;
use aos_hub_db::db::InboundEndpointHost;
use aos_hub_db::db::RegistryRecord;
use aos_hub_model::auth::jwt::OciRepositoryGrant;
use aos_hub_model::auth::jwt::OciTokenGrant;
use aos_hub_model::delivery_http::DeliveryMethod;
use aos_hub_model::delivery_http::HttpTimestamp;

/// Distribution API version advertised on every OCI response.
pub const DISTRIBUTION_API_VERSION: &str = "registry/2.0";

/// Header advertising the Distribution protocol version.
pub const DISTRIBUTION_API_VERSION_HEADER: HeaderName =
    HeaderName::from_static("docker-distribution-api-version");

/// Header carrying the canonical content digest.
pub const CONTENT_DIGEST_HEADER: HeaderName = HeaderName::from_static("docker-content-digest");

/// Header advertising that OCI blob uploads require the direct-upload protocol.
pub const DIRECT_UPLOAD_HEADER: HeaderName = HeaderName::from_static("aos-direct-upload");

/// Header carrying the owning registry's stable identifier for direct-upload discovery.
pub const REGISTRY_ID_HEADER: HeaderName = HeaderName::from_static("aos-registry-id");

/// Short-lived pull-token lifetime.
pub const OCI_PULL_TOKEN_TTL_SECONDS: i64 = 300;

/// Returns the opaque KV key projecting one canonical OCI authority to its
/// owning registry incarnation.
#[must_use]
pub fn oci_route_projection_key(authority: &str) -> String {
    format!(
        "oci-route:{}",
        hex::encode(Sha256::digest(authority.as_bytes()))
    )
}

/// Repairs a missing or stale execution-affinity hint after authoritative routing.
///
/// # Errors
///
/// Returns an error when reading or repairing the KV projection fails.
pub(crate) async fn refresh_oci_route_projection(
    kv: &dyn crate::kv::KvStore,
    authority: &str,
    registry_stable_id: &str,
) -> Result<()> {
    let key = oci_route_projection_key(authority);
    // The database still authorizes every request. This hint needs a write only
    // when its registry incarnation changes, not for every blob or manifest.
    if kv.get(&key).await?.as_deref() == Some(registry_stable_id.as_bytes()) {
        return Ok(());
    }

    kv.put_str(&key, registry_stable_id, None).await
}

/// Removes a single-registry affinity hint from an authority that an instance
/// OCI route now shares between registries.
///
/// # Errors
///
/// Returns an error when reading or deleting the KV projection fails.
pub(crate) async fn clear_oci_route_projection(
    kv: &dyn crate::kv::KvStore,
    authority: &str,
) -> Result<()> {
    let key = oci_route_projection_key(authority);
    if kv.get(&key).await?.is_none() {
        return Ok(());
    }
    kv.delete(&key).await
}

/// Returns the fixed-width execution affinity for one registry-owned OCI
/// repository.
#[must_use]
pub fn oci_repository_affinity(registry_stable_id: &str, repository: &RepositoryName) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"aos-hub-oci-repository-affinity-v1\0");
    hasher.update(registry_stable_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(repository.as_str().as_bytes());
    hex::encode(hasher.finalize())[..32].to_string()
}

/// One exact request on a registry's root `/v2` surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciRequest {
    /// Distribution version discovery.
    Ping,
    /// Same-authority repository-token exchange.
    Token,
    /// Immutable blob bytes.
    Blob {
        /// Exact repository local to the route's registry.
        repository: RepositoryName,
        /// Exact SHA-256 digest.
        digest: Sha256Digest,
    },
    /// Repository blob-upload collection.
    BlobUploadCollection {
        /// Exact repository local to the route's registry.
        repository: RepositoryName,
    },
    /// One durable resumable blob-upload session.
    BlobUpload {
        /// Exact repository local to the route's registry.
        repository: RepositoryName,
        /// Opaque server-minted upload identity.
        upload_id: String,
    },
    /// Manifest or index bytes addressed by tag or digest.
    Manifest {
        /// Exact repository local to the route's registry.
        repository: RepositoryName,
        /// Exact tag or SHA-256 digest.
        reference: ManifestReference,
    },
    /// Deterministic repository tag listing.
    Tags {
        /// Exact repository local to the route's registry.
        repository: RepositoryName,
    },
    /// OCI 1.1 referrer listing.
    Referrers {
        /// Exact repository local to the route's registry.
        repository: RepositoryName,
        /// Exact referred subject digest.
        digest: Sha256Digest,
    },
}

impl OciRequest {
    /// Replaces the repository of a repository-scoped operation.
    ///
    /// Instance OCI routes resolve the wire name to a registry-local name and
    /// rebind the parsed operation; `Ping` and `Token` are returned unchanged.
    #[must_use]
    pub fn with_repository(self, repository: RepositoryName) -> Self {
        match self {
            Self::Blob { digest, .. } => Self::Blob { repository, digest },
            Self::BlobUploadCollection { .. } => Self::BlobUploadCollection { repository },
            Self::BlobUpload { upload_id, .. } => Self::BlobUpload {
                repository,
                upload_id,
            },
            Self::Manifest { reference, .. } => Self::Manifest {
                repository,
                reference,
            },
            Self::Tags { .. } => Self::Tags { repository },
            Self::Referrers { digest, .. } => Self::Referrers { repository, digest },
            Self::Ping | Self::Token => self,
        }
    }

    /// Returns the repository named by a repository-scoped operation.
    #[must_use]
    pub const fn repository(&self) -> Option<&RepositoryName> {
        match self {
            Self::Blob { repository, .. }
            | Self::BlobUploadCollection { repository }
            | Self::BlobUpload { repository, .. }
            | Self::Manifest { repository, .. }
            | Self::Tags { repository }
            | Self::Referrers { repository, .. } => Some(repository),
            Self::Ping | Self::Token => None,
        }
    }
}

/// Failure to interpret an exact Distribution path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciPathError {
    /// The path does not name a supported v1 endpoint.
    Unknown,
    /// A repository, tag, or digest is non-canonical.
    InvalidReference,
}

/// Parses one route-relative canonical path without normalization fallback.
///
/// # Errors
///
/// Returns [`OciPathError::InvalidReference`] for malformed repository,
/// digest, or tag bytes, and [`OciPathError::Unknown`] for unsupported paths.
pub fn parse_oci_path(path: &str) -> std::result::Result<OciRequest, OciPathError> {
    let path = path.trim_start_matches('/');
    if path == "v2" || path == "v2/" {
        return Ok(OciRequest::Ping);
    }
    if path == "v2/token" {
        return Ok(OciRequest::Token);
    }
    let rest = path.strip_prefix("v2/").ok_or(OciPathError::Unknown)?;
    if rest.contains('%') || rest.contains('\\') || rest.contains("//") {
        return Err(OciPathError::InvalidReference);
    }
    if let Some(repository) = rest.strip_suffix("/tags/list") {
        return RepositoryName::parse(repository)
            .map(|repository| OciRequest::Tags { repository })
            .map_err(|_| OciPathError::InvalidReference);
    }
    if let Some((repository, digest)) = rest.rsplit_once("/referrers/") {
        return Ok(OciRequest::Referrers {
            repository: RepositoryName::parse(repository)
                .map_err(|_| OciPathError::InvalidReference)?,
            digest: Sha256Digest::parse(digest).map_err(|_| OciPathError::InvalidReference)?,
        });
    }
    if let Some(repository) = rest.strip_suffix("/blobs/uploads/") {
        return RepositoryName::parse(repository)
            .map(|repository| OciRequest::BlobUploadCollection { repository })
            .map_err(|_| OciPathError::InvalidReference);
    }
    if let Some((repository, upload_id)) = rest.rsplit_once("/blobs/uploads/") {
        if upload_id.is_empty()
            || upload_id.len() > 128
            || !upload_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(OciPathError::InvalidReference);
        }
        return Ok(OciRequest::BlobUpload {
            repository: RepositoryName::parse(repository)
                .map_err(|_| OciPathError::InvalidReference)?,
            upload_id: upload_id.to_string(),
        });
    }
    if let Some((repository, digest)) = rest.rsplit_once("/blobs/") {
        return Ok(OciRequest::Blob {
            repository: RepositoryName::parse(repository)
                .map_err(|_| OciPathError::InvalidReference)?,
            digest: Sha256Digest::parse(digest).map_err(|_| OciPathError::InvalidReference)?,
        });
    }
    if let Some((repository, reference)) = rest.rsplit_once("/manifests/") {
        return Ok(OciRequest::Manifest {
            repository: RepositoryName::parse(repository)
                .map_err(|_| OciPathError::InvalidReference)?,
            reference: ManifestReference::parse(reference)
                .map_err(|_| OciPathError::InvalidReference)?,
        });
    }
    Err(OciPathError::Unknown)
}

/// Parsed standard token-exchange query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciTokenRequest {
    /// Exact canonical service authority.
    pub service: String,
    /// Sorted, unique repository/action grants requested by the client.
    pub grants: Vec<OciRepositoryGrant>,
}

/// Parses one `service` and one or more repository scope fields.
///
/// # Errors
///
/// Returns an error for missing, duplicate, extra, malformed, or broader
/// query fields and scopes.
pub fn parse_token_query(query: &str) -> Result<OciTokenRequest> {
    let pairs = url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
    if !(2..=9).contains(&pairs.len()) {
        bail!("OCI token query requires service and one to eight scopes");
    }
    let mut service = None;
    let mut grants = BTreeMap::<RepositoryName, Vec<String>>::new();
    for (key, value) in pairs {
        match key.as_ref() {
            "service" if service.is_none() => service = Some(value.into_owned()),
            "scope" => {
                let scope = value
                    .strip_prefix("repository:")
                    .context("OCI token scope must start with repository")?;
                let (repository, actions) = scope
                    .rsplit_once(':')
                    .context("OCI token scope must name repository actions")?;
                let repository = RepositoryName::parse(repository)?;
                let actions = actions.split(',').collect::<Vec<_>>();
                if actions.is_empty()
                    || actions.len() > 2
                    || actions
                        .iter()
                        .any(|action| !matches!(*action, "pull" | "push"))
                {
                    bail!("OCI token scope actions must be pull and/or push");
                }
                let entry = grants.entry(repository).or_default();
                entry.extend(actions.into_iter().map(str::to_string));
                entry.sort();
                entry.dedup();
            }
            _ => bail!("OCI token query contains duplicate or unsupported fields"),
        }
    }
    let service = service.context("OCI token service is missing")?;
    if service.is_empty()
        || service.len() > 255
        || !service.is_ascii()
        || service.chars().any(char::is_control)
    {
        bail!("OCI token service is malformed");
    }
    if grants.is_empty() || grants.len() > 8 {
        bail!("OCI token query contains no scopes or too many repositories");
    }
    Ok(OciTokenRequest {
        service,
        grants: grants
            .into_iter()
            .map(|(repository, actions)| OciRepositoryGrant {
                repository,
                actions,
            })
            .collect(),
    })
}

/// Renders the exact service authority bound into challenges and tokens.
///
/// # Errors
///
/// Returns an error for unsupported schemes or malformed persisted host bytes.
pub fn canonical_service_authority(
    scheme: &str,
    host: &InboundEndpointHost,
    port: u16,
) -> Result<String> {
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => bail!("OCI authority scheme must be http or https"),
    };
    let rendered = match host {
        InboundEndpointHost::Domain(domain) => domain.clone(),
        InboundEndpointHost::Ipv4(bytes) => {
            let octets: [u8; 4] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("OCI IPv4 authority has invalid bytes"))?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        InboundEndpointHost::Ipv6(bytes) => {
            let octets: [u8; 16] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("OCI IPv6 authority has invalid bytes"))?;
            format!("[{}]", std::net::Ipv6Addr::from(octets))
        }
    };
    if port == default_port {
        Ok(rendered)
    } else {
        Ok(format!("{rendered}:{port}"))
    }
}

/// Builds the standard same-authority Bearer challenge for one repository.
#[must_use]
pub fn pull_challenge(scheme: &str, authority: &str, repository: &RepositoryName) -> String {
    repository_challenge(scheme, authority, repository, "pull")
}

/// Builds a standard same-authority Bearer challenge for exact actions.
#[must_use]
pub fn repository_challenge(
    scheme: &str,
    authority: &str,
    repository: &RepositoryName,
    actions: &str,
) -> String {
    format!(
        "Bearer realm=\"{scheme}://{authority}/v2/token\",service=\"{authority}\",scope=\"repository:{repository}:{actions}\""
    )
}

/// Standard token-service JSON response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OciTokenResponse {
    /// Compact repository-scoped bearer.
    pub token: String,
    /// Alias required by some Distribution clients.
    pub access_token: String,
    /// Lifetime in seconds.
    pub expires_in: i64,
    /// RFC 3339 UTC issue time.
    pub issued_at: String,
}

/// Typed route state carried from authority resolution to the internal handler.
#[derive(Debug, Clone)]
pub struct ResolvedOciRoute {
    /// Exact registry database id selected by the delivery route.
    ///
    /// `None` only for version discovery on an instance OCI route that binds
    /// no default registry; every repository request names its registry.
    pub registry_id: Option<i64>,
    /// Exact canonical service authority.
    pub authority: String,
    /// Trusted listener scheme used by the same-authority token realm.
    pub scheme: String,
    /// Exact route-level access policy selected by topology resolution.
    pub access_policy_kind: String,
    /// Registry slug that prefixes repository names on the wire.
    ///
    /// Set when an instance OCI route resolved the request through a registry
    /// namespace. [`Self::request`] already carries the registry-local name;
    /// challenges, `Location` and `Link` headers, and tag listings render the
    /// prefixed wire name again.
    pub repository_prefix: Option<String>,
    /// Exact parsed Distribution operation, local to the registry.
    pub request: OciRequest,
}

impl ResolvedOciRoute {
    /// Returns the wire name clients use for a registry-local repository.
    #[must_use]
    pub fn wire_repository(&self, repository: &RepositoryName) -> RepositoryName {
        namespace::wire_repository(self.repository_prefix.as_deref(), repository)
            .unwrap_or_else(|_| repository.clone())
    }
}

/// Rewrites registry-local `Location` and `Link` paths to their wire form.
///
/// The read and write handlers render `/v2/<local>/...` because they only know
/// the registry-local repository; a namespace prefix is a route-level concern,
/// so it is applied once here instead of in every handler.
fn namespace_response(
    mut response: Response,
    prefix: Option<&str>,
    repository: &RepositoryName,
) -> Response {
    let Some(prefix) = prefix else {
        return response;
    };
    let local = format!("/v2/{}/", repository.as_str());
    let wire = format!("/v2/{prefix}/{}/", repository.as_str());
    for name in [header::LOCATION, header::LINK] {
        let Some(rewritten) = response
            .headers()
            .get(&name)
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.contains(&local))
            .map(|value| value.replacen(&local, &wire, 1))
        else {
            continue;
        };
        if let Ok(value) = HeaderValue::from_str(&rewritten) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

/// Strips the route's namespace prefix from every requested token scope.
///
/// Token claims hold registry-local names so [`RpcService::authorize_oci_action`]
/// compares them with the already-localized request. A scope outside the
/// prefix cannot belong to the resolved registry and is rejected.
fn localize_token_grants(
    prefix: Option<&str>,
    grants: &[OciRepositoryGrant],
) -> Option<Vec<OciRepositoryGrant>> {
    let Some(prefix) = prefix else {
        return Some(grants.to_vec());
    };
    grants
        .iter()
        .map(|grant| {
            namespace::local_repository(prefix, &grant.repository).map(|repository| {
                OciRepositoryGrant {
                    repository,
                    actions: grant.actions.clone(),
                }
            })
        })
        .collect()
}

impl RpcService {
    /// Exchanges an existing Hub bearer or provisioning-token Basic password
    /// for one short-lived set of repository-scoped OCI grants.
    ///
    /// The repository need not exist; authorization is evaluated only against
    /// the already-resolved owning registry so the token endpoint is not a
    /// private repository existence oracle. A `hub_auth` delivery route
    /// requires Hub credentials even when the registry itself is public.
    ///
    /// # Errors
    ///
    /// Returns an authentication, registry authorization, malformed credential,
    /// or token-signing error.
    pub async fn mint_oci_token(
        &self,
        registry: &RegistryRecord,
        authority: &str,
        grants: &[OciRepositoryGrant],
        authorization: Option<&str>,
        route_requires_hub_auth: bool,
    ) -> Result<OciTokenResponse, RpcError> {
        let wants_push = grants
            .iter()
            .any(|grant| grant.actions.iter().any(|action| action.as_str() == "push"));
        let read_requires_auth = route_requires_hub_auth
            || !(registry.visibility == "public" || registry.org_id.is_none());
        let registry_scope = self.registry_scope(registry).await?;
        let (subject, hub_bearer, owner_kind, owner_incarnation) = match authorization {
            Some(value) if value.starts_with("Bearer ") => {
                let claims = self.require_claims(Some(value))?;
                let (owner_kind, owner_incarnation) = if claims.browser_session_id_hash.is_some() {
                    // Ordinary browser Distribution remains supported. The
                    // direct branch separately refuses its pseudo-token subject.
                    (None, None)
                } else {
                    let current = if wants_push || read_requires_auth {
                        self.db
                            .current_token_authority_for_target(
                                &claims.sub,
                                registry_scope.as_str(),
                            )
                            .await
                            .map_err(RpcError::internal)?
                    } else {
                        self.db
                            .token_provenance(&claims.sub)
                            .await
                            .map_err(RpcError::internal)?
                    }
                    .ok_or_else(|| {
                        RpcError::Unauthenticated("current API token required".into())
                    })?;
                    (
                        Some(current.owner.kind.as_str().to_owned()),
                        current.owner_incarnation,
                    )
                };
                (
                    format!("hub:{}", claims.sub),
                    value.to_string(),
                    owner_kind,
                    owner_incarnation,
                )
            }
            Some(value) if value.starts_with("Basic ") => {
                let encoded = value.strip_prefix("Basic ").unwrap_or_default();
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| RpcError::Unauthenticated("invalid Basic credentials".into()))?;
                let decoded = String::from_utf8(decoded)
                    .map_err(|_| RpcError::Unauthenticated("invalid Basic credentials".into()))?;
                let (_, secret) = decoded
                    .split_once(':')
                    .ok_or_else(|| RpcError::Unauthenticated("invalid Basic credentials".into()))?;
                let auth = if wants_push || read_requires_auth {
                    self.validate_token_cached_for_target(secret, registry_scope.as_str())
                        .await
                        .map_err(RpcError::internal)?
                } else {
                    self.validate_token_cached(secret)
                        .await
                        .map_err(RpcError::internal)?
                }
                .ok_or_else(|| RpcError::Unauthenticated("invalid credentials".into()))?;
                let bearer = self.jwt_keys.mint(&auth, 60).map_err(RpcError::internal)?;
                (
                    format!("token:{}", auth.token_id),
                    format!("Bearer {bearer}"),
                    Some(auth.owner.kind.as_str().to_owned()),
                    auth.owner_incarnation.clone(),
                )
            }
            Some(_) => {
                return Err(RpcError::Unauthenticated(
                    "OCI token exchange requires Bearer or Basic credentials".into(),
                ));
            }
            None if !wants_push && !read_requires_auth => {
                ("anonymous".to_string(), String::new(), None, None)
            }
            None => {
                return Err(RpcError::Unauthenticated(
                    "credentials are required for this registry".into(),
                ));
            }
        };
        if wants_push && !registry_supports_oci_writes(registry.org_id) {
            return Err(RpcError::PermissionDenied(
                "OCI writes require an organization-owned registry".into(),
            ));
        }
        if wants_push {
            self.require_authenticated_registry_publish(Some(&hub_bearer), registry)
                .await?;
        }
        if read_requires_auth
            && grants
                .iter()
                .any(|grant| grant.actions.iter().any(|action| action.as_str() == "pull"))
        {
            self.require_authenticated_registry_read(Some(&hub_bearer), registry)
                .await?;
        }
        let token = self
            .jwt_keys
            .mint_oci(
                &OciTokenGrant {
                    subject,
                    owner_kind,
                    owner_incarnation,
                    authority: authority.to_string(),
                    registry_stable_id: registry.stable_id.clone(),
                    grants: grants.to_vec(),
                },
                OCI_PULL_TOKEN_TTL_SECONDS,
            )
            .map_err(RpcError::internal)?;
        Ok(OciTokenResponse {
            access_token: token.clone(),
            token,
            expires_in: OCI_PULL_TOKEN_TTL_SECONDS,
            issued_at: format_rfc3339_utc(aos_hub_model::clock::now_unix_secs()),
        })
    }

    /// Authorizes one exact repository action without performing object lookup.
    ///
    /// # Errors
    ///
    /// Returns an authentication or repository-scope mismatch for a private
    /// registry or a `hub_auth` delivery route. Public registry pulls remain
    /// anonymous only on an explicitly public route.
    pub fn authorize_oci_action(
        &self,
        registry: &RegistryRecord,
        authority: &str,
        repository: &RepositoryName,
        required_action: &str,
        authorization: Option<&str>,
        route_requires_oci_token: bool,
    ) -> Result<(), RpcError> {
        if required_action == "pull"
            && !route_requires_oci_token
            && (registry.visibility == "public" || registry.org_id.is_none())
        {
            return Ok(());
        }
        let header = authorization
            .ok_or_else(|| RpcError::Unauthenticated("OCI repository token is required".into()))?;
        let token = aos_core::net::extract_bearer_token(header).ok_or_else(|| {
            RpcError::Unauthenticated("Authorization header must start with Bearer".into())
        })?;
        let claims = self
            .jwt_keys
            .verify_oci_claims(token)
            .map_err(|error| RpcError::Unauthenticated(error.to_string()))?;
        if claims.aud != authority
            || claims.registry != registry.stable_id
            || !claims.grants.iter().any(|grant| {
                grant.repository == *repository
                    && grant.actions.iter().any(|action| action == required_action)
            })
        {
            return Err(RpcError::PermissionDenied(
                "OCI token is not authorized for this repository request".into(),
            ));
        }
        Ok(())
    }

    /// Serves one already-routed read-only Distribution request.
    ///
    /// # Errors
    ///
    /// This method renders protocol errors into the returned response. It does
    /// not return transport errors to the outer Connect router.
    pub async fn serve_oci(
        self: Arc<Self>,
        resolved: ResolvedOciRoute,
        method: Method,
        headers: HeaderMap,
        query: Option<&str>,
        body: Body,
    ) -> Response {
        let head = method == Method::HEAD;
        if resolved.request == OciRequest::Ping && !self.container_rollout.distribution_enabled() {
            return unavailable_response("OCI Distribution rollout is disabled", head);
        }
        if !matches!(resolved.request, OciRequest::Ping | OciRequest::Token) {
            let Some(action) =
                oci_request_action_for_rollout(&resolved.request, &method, self.container_rollout)
            else {
                return method_not_allowed_response(
                    "method is not supported for this Distribution endpoint",
                    head,
                );
            };
            if !self.container_rollout.distribution_action_enabled(action) {
                return unavailable_response("OCI Distribution action is disabled", head);
            }
        }
        let registry = match resolved.registry_id {
            Some(registry_id) => match self.db.registry_by_id(registry_id).await {
                Ok(Some(registry)) => Some(registry),
                Ok(None) => {
                    return distribution_error_response(
                        StatusCode::NOT_FOUND,
                        DistributionErrorCode::NameUnknown,
                        "repository unknown",
                        None,
                        head,
                    );
                }
                Err(_) => return unavailable_response("registry catalog is unavailable", head),
            },
            // An instance route without a default registry still answers
            // version discovery for every namespace it serves.
            None if resolved.request == OciRequest::Ping => None,
            None => {
                return distribution_error_response(
                    StatusCode::NOT_FOUND,
                    DistributionErrorCode::NameUnknown,
                    "repository unknown",
                    None,
                    head,
                );
            }
        };
        if let Some(org_id) = registry.as_ref().and_then(|registry| registry.org_id) {
            match self.db.org_is_active(org_id).await {
                Ok(true) => {}
                Ok(false) => {
                    return distribution_error_response(
                        StatusCode::NOT_FOUND,
                        DistributionErrorCode::NameUnknown,
                        "repository unknown",
                        None,
                        head,
                    );
                }
                Err(_) => return unavailable_response("registry catalog is unavailable", head),
            }
        }
        if resolved.request == OciRequest::Ping {
            if !matches!(method, Method::GET | Method::HEAD) {
                return method_not_allowed_response(
                    "registry discovery accepts GET and HEAD",
                    head,
                );
            }
            let mut response = if head {
                (StatusCode::OK, Body::empty()).into_response()
            } else {
                (StatusCode::OK, [(header::CONTENT_LENGTH, "2")], "{}").into_response()
            };
            add_distribution_version(&mut response);
            return response;
        }
        let Some(registry) = registry else {
            return distribution_error_response(
                StatusCode::NOT_FOUND,
                DistributionErrorCode::NameUnknown,
                "repository unknown",
                None,
                head,
            );
        };
        let route_requires_hub_auth = resolved.access_policy_kind == "hub_auth";
        if resolved.request == OciRequest::Token {
            if head {
                return distribution_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    DistributionErrorCode::Unsupported,
                    "token exchange requires GET",
                    None,
                    true,
                );
            }
            if !self.container_rollout.distribution_enabled() {
                return unavailable_response("OCI Distribution rollout is disabled", false);
            }
            let token_request = match parse_token_query(query.unwrap_or_default()) {
                Ok(request) if request.service == resolved.authority => request,
                Ok(_) | Err(_) => {
                    return distribution_error_response(
                        StatusCode::BAD_REQUEST,
                        DistributionErrorCode::Unauthorized,
                        "invalid OCI token service or scope",
                        None,
                        false,
                    );
                }
            };
            if token_request
                .grants
                .iter()
                .any(|grant| token_grant_requests_disabled_action(grant, self.container_rollout))
            {
                return unavailable_response("OCI Distribution action is disabled", false);
            }
            let Some(grants) =
                localize_token_grants(resolved.repository_prefix.as_deref(), &token_request.grants)
            else {
                return distribution_error_response(
                    StatusCode::BAD_REQUEST,
                    DistributionErrorCode::Unauthorized,
                    "invalid OCI token service or scope",
                    None,
                    false,
                );
            };
            let authorization = headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok());
            return match self
                .mint_oci_token(
                    &registry,
                    &resolved.authority,
                    &grants,
                    authorization,
                    route_requires_hub_auth,
                )
                .await
            {
                Ok(token) => {
                    let mut response = axum::Json(token).into_response();
                    response.headers_mut().insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("private, no-store"),
                    );
                    add_distribution_version(&mut response);
                    response
                }
                Err(RpcError::PermissionDenied(_)) => distribution_error_response(
                    StatusCode::FORBIDDEN,
                    DistributionErrorCode::Denied,
                    "permission denied",
                    None,
                    false,
                ),
                Err(RpcError::Internal | RpcError::Unavailable(_)) => distribution_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    DistributionErrorCode::Unsupported,
                    "token service is temporarily unavailable",
                    None,
                    false,
                ),
                Err(_) => {
                    let repository = &token_request.grants[0].repository;
                    let actions = token_request.grants[0].actions.join(",");
                    let challenge =
                        pull_challenge(&resolved.scheme, &resolved.authority, repository);
                    let challenge = if actions == "pull" {
                        challenge
                    } else {
                        repository_challenge(
                            &resolved.scheme,
                            &resolved.authority,
                            repository,
                            &actions,
                        )
                    };
                    distribution_error_response(
                        StatusCode::UNAUTHORIZED,
                        DistributionErrorCode::Unauthorized,
                        "authentication required",
                        Some(&challenge),
                        false,
                    )
                }
            };
        }

        let Some(repository_name) = resolved.request.repository() else {
            return distribution_error_response(
                StatusCode::NOT_FOUND,
                DistributionErrorCode::Unsupported,
                "unsupported Distribution request",
                None,
                head,
            );
        };
        let wire_name = resolved.wire_repository(repository_name);
        let authorization = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let Some(required_action) =
            oci_request_action_for_rollout(&resolved.request, &method, self.container_rollout)
        else {
            return method_not_allowed_response(
                "method is not supported for this Distribution endpoint",
                head,
            );
        };
        if let Err(error) = self.authorize_oci_action(
            &registry,
            &resolved.authority,
            repository_name,
            required_action,
            authorization,
            route_requires_hub_auth,
        ) {
            if matches!(error, RpcError::PermissionDenied(_)) {
                return distribution_error_response(
                    StatusCode::FORBIDDEN,
                    DistributionErrorCode::Denied,
                    "permission denied",
                    None,
                    head,
                );
            }
            let challenge = repository_challenge(
                &resolved.scheme,
                &resolved.authority,
                &wire_name,
                required_action,
            );
            return distribution_error_response(
                StatusCode::UNAUTHORIZED,
                DistributionErrorCode::Unauthorized,
                "authentication required",
                Some(&challenge),
                head,
            );
        }
        if required_action == "push" && !registry_supports_oci_writes(registry.org_id) {
            return distribution_error_response(
                StatusCode::FORBIDDEN,
                DistributionErrorCode::Denied,
                "OCI writes require an organization-owned registry",
                None,
                head,
            );
        }
        if self.hybrid_delivery
            && matches!(
                (&resolved.request, &method),
                (OciRequest::BlobUploadCollection { .. }, &Method::POST)
            )
        {
            // Both transports authenticate the original owner and empty body
            // before creating a repository. Explicit proxy mode uses the
            // Distribution session whose chunks remain in the Worker.
            let external = match self.hybrid_external_oci_writer(&registry).await {
                Ok(external) => external,
                Err(response) => return response,
            };
            let prefix = resolved.repository_prefix.as_deref();
            let response = if external
                || self.hybrid_upload_mode
                    == aos_hub_db::hybrid_upload::HybridUploadMode::WorkerProxy
            {
                self.begin_worker_oci_allocation_request(
                    &registry,
                    repository_name,
                    prefix,
                    &resolved.authority,
                    &headers,
                    query,
                    body,
                )
                .await
            } else {
                self.begin_direct_oci_allocation_request(
                    &registry,
                    repository_name,
                    &resolved.authority,
                    &headers,
                    query,
                    body,
                )
                .await
            };
            return namespace_response(response, prefix, repository_name);
        }
        let is_blob_head = head && matches!(resolved.request, OciRequest::Blob { .. });
        let creates_repository = matches!(
            (&resolved.request, &method),
            (OciRequest::BlobUploadCollection { .. }, &Method::POST)
                | (OciRequest::Manifest { .. }, &Method::PUT)
        );
        let repository = match self.db.oci_repository(registry.id, repository_name).await {
            Ok(Some(repository)) => repository,
            Ok(None) if creates_repository => {
                match self
                    .db
                    .ensure_oci_repository(
                        registry.id,
                        repository_name,
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .await
                {
                    Ok(repository) => repository,
                    Err(_) => {
                        return unavailable_response(
                            "repository could not be created for push",
                            head,
                        );
                    }
                }
            }
            Ok(None) => {
                let mut response = distribution_error_response(
                    StatusCode::NOT_FOUND,
                    DistributionErrorCode::NameUnknown,
                    "repository unknown",
                    None,
                    head,
                );
                // First push to a brand-new repository probes `HEAD /v2/<repo>/blobs/<digest>`
                // before any repository row exists; emit direct-upload readiness so the
                // client selects the canonical direct allocator instead of legacy POST.
                if is_blob_head && self.requires_direct_oci_upload(&registry).await {
                    add_direct_upload_readiness(&mut response, &registry.stable_id);
                }
                return response;
            }
            Err(_) => return unavailable_response("repository catalog is unavailable", head),
        };
        let private = resolved.access_policy_kind != "public"
            || !(registry.visibility == "public" || registry.org_id.is_none())
            || authorization.is_some();
        // A push-only rollout authorizes immutable blob/manifest HEAD probes
        // with the push grant, but those probes still use the read-side object
        // responder. Only protocol write operations enter the write handler.
        let prefix = resolved.repository_prefix;
        if oci_request_action(&resolved.request, &method) == Some("push") {
            let response = self
                .serve_oci_write(
                    &registry,
                    &repository,
                    prefix.as_deref(),
                    &resolved.authority,
                    resolved.request,
                    method,
                    headers,
                    query,
                    body,
                )
                .await;
            return namespace_response(response, prefix.as_deref(), &repository.name);
        }
        let response = match resolved.request {
            OciRequest::Blob { digest, .. } => {
                let mut response =
                    match self.db.oci_blob_for_repository(repository.id, digest).await {
                        Ok(Some(blob)) => {
                            self.serve_oci_object(
                                &headers,
                                &method,
                                registry.id,
                                blob.object_key,
                                blob.digest,
                                blob.byte_size,
                                blob.media_type,
                                private,
                                true,
                            )
                            .await
                        }
                        Ok(None) => distribution_error_response(
                            StatusCode::NOT_FOUND,
                            DistributionErrorCode::BlobUnknown,
                            "blob unknown",
                            None,
                            head,
                        ),
                        Err(_) => return unavailable_response("blob catalog is unavailable", head),
                    };
                if is_blob_head
                    && matches!(response.status(), StatusCode::OK | StatusCode::NOT_FOUND)
                    && self.requires_direct_oci_upload(&registry).await
                {
                    add_direct_upload_readiness(&mut response, &registry.stable_id);
                }
                response
            }
            OciRequest::Manifest { reference, .. } => {
                let manifest = match self
                    .db
                    .oci_manifest_for_repository(repository.id, &reference)
                    .await
                {
                    Ok(Some(manifest)) => manifest,
                    Ok(None) => {
                        return distribution_error_response(
                            StatusCode::NOT_FOUND,
                            DistributionErrorCode::ManifestUnknown,
                            "manifest unknown",
                            None,
                            head,
                        );
                    }
                    Err(_) => {
                        return unavailable_response("manifest catalog is unavailable", head);
                    }
                };
                if !accepts_media_type(&headers, manifest.media_type) {
                    return distribution_error_response(
                        StatusCode::NOT_ACCEPTABLE,
                        DistributionErrorCode::Unsupported,
                        "manifest media type is not acceptable",
                        None,
                        head,
                    );
                }
                self.serve_oci_object(
                    &headers,
                    &method,
                    registry.id,
                    manifest.object_key,
                    manifest.digest,
                    manifest.byte_size,
                    manifest.media_type,
                    private,
                    false,
                )
                .await
            }
            OciRequest::Tags { .. } => {
                serve_tags(&self, &method, &repository, &wire_name, query, private).await
            }
            OciRequest::Referrers { digest, .. } => {
                serve_referrers(&self, &method, &repository, digest, query, private).await
            }
            OciRequest::BlobUploadCollection { .. } | OciRequest::BlobUpload { .. } => {
                method_not_allowed_response("upload status accepts GET or HEAD", head)
            }
            OciRequest::Ping | OciRequest::Token => distribution_error_response(
                StatusCode::NOT_FOUND,
                DistributionErrorCode::Unsupported,
                "unsupported Distribution request",
                None,
                head,
            ),
        };
        namespace_response(response, prefix.as_deref(), &repository.name)
    }

    /// Returns whether OCI blob uploads to `registry` require the direct-upload
    /// control protocol rather than legacy or Worker-proxied Distribution chunks.
    async fn requires_direct_oci_upload(&self, registry: &RegistryRecord) -> bool {
        if !self.hybrid_delivery
            || self.hybrid_upload_mode != aos_hub_db::hybrid_upload::HybridUploadMode::Direct
            || self.deployment_id.is_none()
            || !registry_supports_oci_writes(registry.org_id)
        {
            return false;
        }
        matches!(self.hybrid_external_oci_writer(registry).await, Ok(false))
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_oci_object(
        &self,
        headers: &HeaderMap,
        method: &Method,
        registry_id: i64,
        object_key: String,
        digest: Sha256Digest,
        byte_size: u64,
        media_type: MediaType,
        private: bool,
        allow_direct_delivery: bool,
    ) -> Response {
        let now = match HttpTimestamp::from_unix_seconds(aos_hub_model::clock::now_unix_secs()) {
            Ok(now) => now,
            Err(_) => {
                return unavailable_response(
                    "server clock is unavailable",
                    *method == Method::HEAD,
                );
            }
        };
        let request = OciHttpRequest {
            method: if *method == Method::HEAD {
                DeliveryMethod::Head
            } else {
                DeliveryMethod::Get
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
        let plan = match crate::oci_http::plan_oci_response(
            &OciHttpMetadata {
                media_type: media_type.as_str().to_string(),
                byte_size,
                digest: digest.to_string(),
            },
            if private {
                OciAccess::Private
            } else {
                OciAccess::Public
            },
            request,
        ) {
            Ok(plan) => plan,
            Err(_) => {
                return distribution_error_response(
                    StatusCode::BAD_REQUEST,
                    DistributionErrorCode::Unsupported,
                    "invalid OCI request headers",
                    None,
                    *method == Method::HEAD,
                );
            }
        };
        let mut response = Response::new(Body::empty());
        let Ok(status) = StatusCode::from_u16(plan.status) else {
            return unavailable_response(
                "invalid internal response status",
                *method == Method::HEAD,
            );
        };
        *response.status_mut() = status;
        for (name, value) in &plan.headers {
            let Ok(name) = HeaderName::try_from(name.as_str()) else {
                return unavailable_response(
                    "invalid internal response header",
                    *method == Method::HEAD,
                );
            };
            let Ok(value) = HeaderValue::from_str(value) else {
                return unavailable_response(
                    "invalid internal response header",
                    *method == Method::HEAD,
                );
            };
            response.headers_mut().insert(name, value);
        }
        if *method == Method::HEAD && plan.status < 300 {
            if self.hybrid_delivery {
                let probe = crate::placement_read::head_verified_image_from_placements(
                    &self.db,
                    self.surface.as_ref(),
                    registry_id,
                    &object_key,
                    &digest.encoded(),
                    byte_size,
                    None,
                )
                .await;
                return match probe {
                    Ok(PlacementReadOutcome::Found(_)) => response,
                    Ok(PlacementReadOutcome::NotFound) | Err(_) => {
                        unavailable_response("OCI object is temporarily unavailable", true)
                    }
                };
            }
            let probe_range = (byte_size > 0).then_some((0, 0));
            let probe = crate::placement_read::stream_verified_image_from_placements(
                &self.db,
                self.surface.as_ref(),
                registry_id,
                &object_key,
                &digest.encoded(),
                byte_size,
                probe_range,
            )
            .await;
            return match probe {
                Ok(PlacementReadOutcome::Found(read)) if read.value.range == probe_range => {
                    response
                }
                Ok(PlacementReadOutcome::Found(_))
                | Ok(PlacementReadOutcome::NotFound)
                | Err(_) => unavailable_response("OCI object is temporarily unavailable", true),
            };
        }
        let Some(range) = plan.body_range else {
            return response;
        };
        // Conditional validators belong to the Hub representation. CDN ETags
        // may differ, so those requests keep the verified streaming responder.
        let has_conditions = [
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
            header::IF_RANGE,
        ]
        .iter()
        .any(|name| headers.contains_key(name));
        if allow_direct_delivery
            && !private
            && *method == Method::GET
            && !has_conditions
            && let Ok(Some(destination)) = self
                .db
                .public_object_delivery_url(registry_id, &object_key, &digest.encoded(), byte_size)
                .await
            && let Ok(location) = HeaderValue::from_str(&destination)
        {
            let mut redirect = Response::new(Body::empty());
            *redirect.status_mut() = StatusCode::TEMPORARY_REDIRECT;
            redirect.headers_mut().insert(header::LOCATION, location);
            redirect.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            redirect
                .headers_mut()
                .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
            redirect.headers_mut().insert(
                "docker-distribution-api-version",
                HeaderValue::from_static("registry/2.0"),
            );
            return redirect;
        }
        if self.hybrid_delivery {
            use aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER;
            use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;
            use aos_hub_db::hybrid_ingress::HybridPlannedDelivery;

            let snapshot = crate::placement_read::head_verified_image_from_placements(
                &self.db,
                self.surface.as_ref(),
                registry_id,
                &object_key,
                &digest.encoded(),
                byte_size,
                None,
            )
            .await;
            let Ok(PlacementReadOutcome::Found(snapshot)) = snapshot else {
                return unavailable_response("OCI object is temporarily unavailable", false);
            };
            let content_type = plan.headers.get("content-type").cloned();
            let cache_control = plan.headers.get("cache-control").cloned();
            let (Some(content_type), Some(cache_control)) = (content_type, cache_control) else {
                return unavailable_response("OCI response metadata is incomplete", false);
            };
            let external_binding = match aos_hub_db::hybrid_ingress::delivery_binding(
                &self.db,
                snapshot.value.binding_id,
            )
            .await
            {
                Ok(binding) => binding,
                Err(_) => {
                    return unavailable_response("OCI delivery binding is unavailable", false);
                }
            };
            let target = HybridDeliveryTarget {
                object_key: snapshot.value.object_key,
                external_binding,
                object_size: snapshot.value.size,
                object_etag: snapshot.value.strong_etag,
                content_type,
                cache_control,
                producer_document: false,
                planned_response: Some(HybridPlannedDelivery {
                    status: plan.status,
                    start: range.start,
                    end: range.end,
                    headers: plan.headers,
                }),
            };
            let encoded = match serde_json::to_vec(&target) {
                Ok(bytes) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
                Err(_) => return unavailable_response("OCI delivery grant is invalid", false),
            };
            return Response::builder()
                .header(HYBRID_DELIVERY_HEADER, encoded)
                .header(header::CACHE_CONTROL, "private, no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| unavailable_response("OCI delivery grant is invalid", false));
        }
        let storage_range = (plan.status == StatusCode::PARTIAL_CONTENT.as_u16())
            .then_some((range.start, range.end));
        let read = crate::placement_read::stream_verified_image_from_placements(
            &self.db,
            self.surface.as_ref(),
            registry_id,
            &object_key,
            &digest.encoded(),
            byte_size,
            storage_range,
        )
        .await;
        match read {
            Ok(PlacementReadOutcome::Found(read)) if read.value.range == storage_range => {
                *response.body_mut() =
                    crate::service::exact_image_body(read.value.body, range.len());
                response
            }
            Ok(PlacementReadOutcome::Found(_)) | Ok(PlacementReadOutcome::NotFound) | Err(_) => {
                distribution_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    DistributionErrorCode::Unsupported,
                    "OCI object is temporarily unavailable",
                    None,
                    *method == Method::HEAD,
                )
            }
        }
    }
}

fn oci_request_action(request: &OciRequest, method: &Method) -> Option<&'static str> {
    match (request, method) {
        (
            OciRequest::Blob { .. }
            | OciRequest::Manifest { .. }
            | OciRequest::Tags { .. }
            | OciRequest::Referrers { .. },
            &Method::GET | &Method::HEAD,
        ) => Some("pull"),
        (OciRequest::Manifest { .. }, &Method::PUT | &Method::DELETE)
        | (OciRequest::BlobUploadCollection { .. }, &Method::POST)
        | (
            OciRequest::BlobUpload { .. },
            &Method::GET | &Method::HEAD | &Method::PATCH | &Method::PUT | &Method::DELETE,
        ) => Some("push"),
        _ => None,
    }
}

fn oci_request_action_for_rollout(
    request: &OciRequest,
    method: &Method,
    rollout: crate::container_rollout::ContainerRollout,
) -> Option<&'static str> {
    let action = oci_request_action(request, method)?;
    if action == "pull"
        && *method == Method::HEAD
        && matches!(
            request,
            OciRequest::Blob { .. } | OciRequest::Manifest { .. }
        )
        && !rollout.pull
        && rollout.push
    {
        // Docker-family clients probe immutable content before uploading it.
        // Treat only those HEAD probes as push when public/read pull is off;
        // GET and catalog reads remain blocked by the pull gate.
        return Some("push");
    }
    Some(action)
}

fn token_grant_requests_disabled_action(
    grant: &OciRepositoryGrant,
    rollout: crate::container_rollout::ContainerRollout,
) -> bool {
    let requests_push = grant.actions.iter().any(|action| action == "push");
    grant.actions.iter().any(|action| match action.as_str() {
        // Push clients conventionally ask for pull,push together so they can
        // issue authenticated HEAD probes. The data-plane gate still rejects
        // GET when pull is disabled.
        "pull" => !rollout.pull && !(rollout.push && requests_push),
        "push" => !rollout.push,
        _ => false,
    })
}

fn method_not_allowed_response(message: &'static str, head: bool) -> Response {
    distribution_error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        DistributionErrorCode::Unsupported,
        message,
        None,
        head,
    )
}

async fn serve_tags(
    service: &RpcService,
    method: &Method,
    repository: &aos_hub_db::db::OciRepositoryRecord,
    wire_name: &RepositoryName,
    query: Option<&str>,
    private: bool,
) -> Response {
    let (limit, last) = match parse_tag_query(query) {
        Ok(query) => query,
        Err(_) => {
            return distribution_error_response(
                StatusCode::BAD_REQUEST,
                DistributionErrorCode::TagInvalid,
                "invalid tag pagination",
                None,
                *method == Method::HEAD,
            );
        }
    };
    let tags = match service
        .db
        .oci_tags(repository.id, limit, last.as_ref())
        .await
    {
        Ok(tags) => tags,
        Err(_) => {
            return unavailable_response("tag catalog is unavailable", *method == Method::HEAD);
        }
    };
    let next = match tags.last() {
        Some(last_tag) => match service
            .db
            .oci_tag_follows(repository.id, &last_tag.name)
            .await
        {
            Ok(true) => Some(last_tag.name.clone()),
            Ok(false) => None,
            Err(_) => {
                return unavailable_response("tag catalog is unavailable", *method == Method::HEAD);
            }
        },
        None => None,
    };
    #[derive(Serialize)]
    struct TagsResponse<'a> {
        name: &'a RepositoryName,
        tags: Vec<&'a Tag>,
    }
    let body = match serde_json::to_vec(&TagsResponse {
        name: wire_name,
        tags: tags.iter().map(|tag| &tag.name).collect(),
    }) {
        Ok(body) => body,
        Err(_) => {
            return unavailable_response("tag response encoding failed", *method == Method::HEAD);
        }
    };
    let mut response = json_response(method.clone(), body, "application/json", private);
    if let Some(next) = next {
        let link = format!(
            "</v2/{}/tags/list?n={limit}&last={next}>; rel=\"next\"",
            repository.name
        );
        let Ok(link) = HeaderValue::from_str(&link) else {
            return unavailable_response("tag pagination encoding failed", *method == Method::HEAD);
        };
        response.headers_mut().insert(header::LINK, link);
    }
    response
}

async fn serve_referrers(
    service: &RpcService,
    method: &Method,
    repository: &aos_hub_db::db::OciRepositoryRecord,
    digest: Sha256Digest,
    query: Option<&str>,
    private: bool,
) -> Response {
    let artifact_type = match parse_referrer_query(query) {
        Ok(artifact_type) => artifact_type,
        Err(_) => {
            return distribution_error_response(
                StatusCode::BAD_REQUEST,
                DistributionErrorCode::Unsupported,
                "invalid referrer filter",
                None,
                *method == Method::HEAD,
            );
        }
    };
    let manifests = match service
        .db
        .oci_referrers(repository.id, digest, artifact_type)
        .await
    {
        Ok(manifests) => manifests,
        Err(_) => {
            return unavailable_response(
                "referrer catalog is unavailable",
                *method == Method::HEAD,
            );
        }
    };
    let index = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests,
        subject: None,
        annotations: Annotations::new(),
    };
    let body = match to_canonical_json(&index) {
        Ok(body) => body,
        Err(_) => {
            return unavailable_response(
                "referrer response encoding failed",
                *method == Method::HEAD,
            );
        }
    };
    json_response(
        method.clone(),
        body,
        MediaType::OciImageIndex.as_str(),
        private,
    )
}

fn parse_tag_query(query: Option<&str>) -> Result<(u32, Option<Tag>)> {
    let Some(query) = query else {
        return Ok((100, None));
    };
    let mut limit = 100_u32;
    let mut saw_limit = false;
    let mut last = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "n" if !saw_limit => {
                limit = value.parse().context("invalid OCI tag page size")?;
                saw_limit = true;
            }
            "last" if last.is_none() => last = Some(Tag::parse(&value)?),
            _ => bail!("unsupported or duplicate OCI tag pagination field"),
        }
    }
    if limit == 0 || limit > aos_hub_db::db::OCI_MAX_TAG_PAGE {
        bail!(
            "OCI tag page size must be between 1 and {}",
            aos_hub_db::db::OCI_MAX_TAG_PAGE
        );
    }
    Ok((limit, last))
}

fn parse_referrer_query(query: Option<&str>) -> Result<Option<MediaType>> {
    let Some(query) = query else {
        return Ok(None);
    };
    let pairs = url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
    if pairs.len() != 1 || pairs[0].0 != "artifactType" {
        bail!("referrer query accepts only one artifactType field");
    }
    MediaType::parse(&pairs[0].1).map(Some).map_err(Into::into)
}

fn json_response(
    method: Method,
    body: Vec<u8>,
    content_type: &'static str,
    private: bool,
) -> Response {
    let length = body.len().to_string();
    let mut response = if method == Method::HEAD {
        Response::new(Body::empty())
    } else {
        Response::new(Body::from(body))
    };
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(length) = HeaderValue::from_str(&length) {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length);
    }
    add_distribution_version(&mut response);
    if private {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Authorization"));
    } else {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, no-cache"),
        );
    }
    response
}

fn accepts_media_type(headers: &HeaderMap, media_type: MediaType) -> bool {
    let values = headers.get_all(header::ACCEPT);
    if values.iter().next().is_none() {
        return true;
    }
    values
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value.split(',').any(|member| {
                let mut pieces = member.split(';');
                let candidate = pieces.next().unwrap_or_default().trim();
                let enabled = pieces.all(|parameter| {
                    let Some((name, value)) = parameter.trim().split_once('=') else {
                        return false;
                    };
                    !name.trim().eq_ignore_ascii_case("q")
                        || value.trim().parse::<f32>().is_ok_and(|quality| {
                            quality.is_finite() && quality > 0.0 && quality <= 1.0
                        })
                });
                let media_range_matches = || {
                    if candidate == "*/*" || candidate.eq_ignore_ascii_case(media_type.as_str()) {
                        return true;
                    }
                    let Some((range_type, range_subtype)) = candidate.split_once('/') else {
                        return false;
                    };
                    let Some((media_type_name, _)) = media_type.as_str().split_once('/') else {
                        return false;
                    };
                    range_subtype == "*" && range_type.eq_ignore_ascii_case(media_type_name)
                };
                enabled && media_range_matches()
            })
        })
}

fn unavailable_response(message: &'static str, head: bool) -> Response {
    distribution_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        DistributionErrorCode::Unsupported,
        message,
        None,
        head,
    )
}

fn add_distribution_version(response: &mut Response) {
    response.headers_mut().insert(
        DISTRIBUTION_API_VERSION_HEADER,
        HeaderValue::from_static(DISTRIBUTION_API_VERSION),
    );
}

fn add_direct_upload_readiness(response: &mut Response, registry_stable_id: &str) {
    if !aos_hub_db::direct_upload::valid_direct_identity(registry_stable_id) {
        return;
    }
    let Ok(registry_id) = HeaderValue::from_str(registry_stable_id) else {
        return;
    };
    response
        .headers_mut()
        .insert(DIRECT_UPLOAD_HEADER, HeaderValue::from_static("1"));
    response
        .headers_mut()
        .insert(REGISTRY_ID_HEADER, registry_id);
}

/// Builds one standard Distribution error response.
#[must_use]
pub fn distribution_error_response(
    status: StatusCode,
    code: DistributionErrorCode,
    message: impl Into<String>,
    challenge: Option<&str>,
    head: bool,
) -> Response {
    let envelope = DistributionErrorEnvelope {
        errors: vec![DistributionError {
            code,
            message: message.into(),
            detail: None,
        }],
    };
    let body = serde_json::to_vec(&envelope).unwrap_or_else(|_| {
        br#"{"errors":[{"code":"UNSUPPORTED","message":"response encoding failed"}]}"#.to_vec()
    });
    let length = body.len().to_string();
    let mut response = if head {
        let mut response = (status, Body::empty()).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Ok(length) = HeaderValue::from_str(&length) {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, length);
        }
        response
    } else {
        (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
    };
    response.headers_mut().insert(
        DISTRIBUTION_API_VERSION_HEADER,
        HeaderValue::from_static(DISTRIBUTION_API_VERSION),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if let Some(challenge) = challenge.and_then(|value| HeaderValue::from_str(value).ok()) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    response
}

fn format_rfc3339_utc(unix_seconds: i64) -> String {
    aos_core::time::format_iso8601_utc(u64::try_from(unix_seconds).unwrap_or(0))
}

/// Returns whether the registry can participate in quota-accounted OCI writes.
///
/// Instance registries have no owning organization and therefore cannot
/// reserve the quota rows required by the upload and publication protocols.
/// They remain valid pull-only registries.
const fn registry_supports_oci_writes(org_id: Option<i64>) -> bool {
    org_id.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct ProjectionKv {
        inner: crate::kv::InMemoryKv,
        writes: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::kv::KvStore for ProjectionKv {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            self.inner.get(key).await
        }

        async fn put(&self, key: &str, value: &[u8], ttl_secs: Option<i64>) -> Result<()> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.put(key, value, ttl_secs).await
        }

        async fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn oci_projection_writes_only_for_missing_or_changed_incarnations() {
        use crate::kv::KvStore;
        use std::sync::atomic::Ordering;

        let kv = ProjectionKv::default();
        let authority = "registry.example";
        let key = oci_route_projection_key(authority);

        for _ in 0..100 {
            refresh_oci_route_projection(&kv, authority, "registry:first")
                .await
                .unwrap();
        }
        assert_eq!(kv.writes.load(Ordering::Relaxed), 1);

        refresh_oci_route_projection(&kv, authority, "registry:replacement")
            .await
            .unwrap();
        assert_eq!(kv.writes.load(Ordering::Relaxed), 2);
        assert_eq!(
            kv.get_str(&key).await.unwrap().as_deref(),
            Some("registry:replacement")
        );

        kv.delete(&key).await.unwrap();
        refresh_oci_route_projection(&kv, authority, "registry:replacement")
            .await
            .unwrap();
        assert_eq!(kv.writes.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn parses_nested_repository_distribution_paths_exactly() {
        assert_eq!(parse_oci_path("v2/"), Ok(OciRequest::Ping));
        assert!(matches!(
            parse_oci_path(&format!("v2/team/base/blobs/{}", Sha256Digest::digest(b"x"))),
            Ok(OciRequest::Blob { repository, .. }) if repository.as_str() == "team/base"
        ));
        assert!(matches!(
            parse_oci_path("v2/team/base/manifests/latest"),
            Ok(OciRequest::Manifest { repository, reference: ManifestReference::Tag(_) })
                if repository.as_str() == "team/base"
        ));
        assert!(matches!(
            parse_oci_path("v2/team/base/blobs/uploads/"),
            Ok(OciRequest::BlobUploadCollection { repository })
                if repository.as_str() == "team/base"
        ));
        assert!(matches!(
            parse_oci_path("v2/team/base/blobs/uploads/01J7YJ-claim"),
            Ok(OciRequest::BlobUpload { repository, upload_id })
                if repository.as_str() == "team/base" && upload_id == "01J7YJ-claim"
        ));
    }

    #[test]
    fn rejects_encoded_or_ambiguous_paths() {
        for path in [
            "v2/a%2fb/manifests/latest",
            "v2/a//b/manifests/latest",
            "v2/a/blobs/sha256:ABC",
            "v2/A/manifests/latest",
            "v2/a/manifests/bad@tag",
            "v2/a/blobs/uploads",
            "v2/a/blobs/uploads/bad_id",
            "v2/a/blobs/uploads/../other",
        ] {
            assert!(parse_oci_path(path).is_err(), "accepted {path}");
        }
    }

    #[test]
    fn token_query_is_exact_sorted_and_repository_scoped() {
        let request =
            parse_token_query("service=containers.example&scope=repository%3Aaos%3Apull").unwrap();
        assert_eq!(request.service, "containers.example");
        assert_eq!(request.grants[0].repository.as_str(), "aos");
        assert_eq!(request.grants[0].actions, ["pull"]);
        let mount = parse_token_query(
            "scope=repository%3Asource%3Apull&service=containers.example&scope=repository%3Aaos%3Apush%2Cpull",
        )
        .unwrap();
        assert_eq!(mount.grants[0].repository.as_str(), "aos");
        assert_eq!(mount.grants[0].actions, ["pull", "push"]);
        assert_eq!(mount.grants[1].repository.as_str(), "source");
        assert!(parse_token_query("service=x&service=y&scope=repository%3Aaos%3Apull").is_err());
        assert!(parse_token_query("service=x&scope=repository%3Aaos%3Adelete").is_err());
    }

    #[test]
    fn authority_preserves_ports_and_ipv6_brackets() {
        assert_eq!(
            canonical_service_authority(
                "https",
                &InboundEndpointHost::Domain("containers.example".into()),
                443
            )
            .unwrap(),
            "containers.example"
        );
        assert_eq!(
            canonical_service_authority(
                "http",
                &InboundEndpointHost::Ipv6(vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                8080
            )
            .unwrap(),
            "[::1]:8080"
        );
    }

    #[test]
    fn token_issue_time_is_rfc3339_utc() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn route_projection_and_repository_affinity_are_domain_separated() {
        let repository = RepositoryName::parse("team/runtime").unwrap();
        let first =
            oci_repository_affinity("registry:00000000000000000000000000000001", &repository);
        assert_eq!(first.len(), 32);
        assert_eq!(
            first,
            oci_repository_affinity("registry:00000000000000000000000000000001", &repository,)
        );
        assert_ne!(
            first,
            oci_repository_affinity("registry:00000000000000000000000000000002", &repository,)
        );
        assert_ne!(
            oci_route_projection_key("registry.example"),
            oci_route_projection_key("registry.example:8443")
        );
    }

    #[test]
    fn accept_negotiation_rejects_zero_quality_members() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static(
                "application/vnd.oci.image.manifest.v1+json;q=0, application/vnd.oci.image.index.v1+json",
            ),
        );
        assert!(!accepts_media_type(&headers, MediaType::OciImageManifest));
        assert!(accepts_media_type(&headers, MediaType::OciImageIndex));
    }

    #[test]
    fn accept_negotiation_supports_case_insensitive_and_type_wildcard_ranges() {
        for value in [
            "Application/Vnd.Oci.Image.Index.V1+Json",
            "APPLICATION/*",
            "text/plain;q=0.2, application/*;q=0.5",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT, HeaderValue::from_str(value).unwrap());
            assert!(accepts_media_type(&headers, MediaType::OciImageIndex));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/*;q=0"),
        );
        assert!(!accepts_media_type(&headers, MediaType::OciImageIndex));
    }

    #[test]
    fn private_json_responses_vary_on_authorization() {
        let response = json_response(Method::HEAD, b"{}".to_vec(), "application/json", true);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "2");
        assert_eq!(response.headers()[header::VARY], "Authorization");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(
            response.headers()[DISTRIBUTION_API_VERSION_HEADER],
            DISTRIBUTION_API_VERSION
        );
    }

    #[test]
    fn public_mutable_json_requires_cache_revalidation() {
        let response = json_response(Method::GET, b"{}".to_vec(), "application/json", false);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, no-cache"
        );
        assert!(response.headers().get(header::VARY).is_none());
    }

    #[test]
    fn only_organization_registries_admit_oci_writes() {
        assert!(registry_supports_oci_writes(Some(7)));
        assert!(!registry_supports_oci_writes(None));
    }

    #[test]
    fn push_only_rollout_allows_authenticated_head_preflight_but_not_get() {
        let rollout = crate::container_rollout::ContainerRollout {
            push: true,
            ..crate::container_rollout::ContainerRollout::all_disabled()
        };
        let request = OciRequest::Blob {
            repository: RepositoryName::parse("aos").unwrap(),
            digest: Sha256Digest::digest(b"blob"),
        };

        assert_eq!(
            oci_request_action_for_rollout(&request, &Method::HEAD, rollout),
            Some("push")
        );
        assert_eq!(
            oci_request_action_for_rollout(&request, &Method::GET, rollout),
            Some("pull")
        );
        assert!(!rollout.distribution_action_enabled("pull"));

        let combined_grant = OciRepositoryGrant {
            repository: RepositoryName::parse("aos").unwrap(),
            actions: vec!["pull".to_string(), "push".to_string()],
        };
        assert!(!token_grant_requests_disabled_action(
            &combined_grant,
            rollout
        ));
        let pull_grant = OciRepositoryGrant {
            repository: RepositoryName::parse("aos").unwrap(),
            actions: vec!["pull".to_string()],
        };
        assert!(token_grant_requests_disabled_action(&pull_grant, rollout));
    }
}
