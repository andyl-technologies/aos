//! Protocol surface adapters (Nix binary cache, REAPI v2 gRPC, OCI Distribution
//! v1.1, and GitHub Actions Cache v2) hosted by `terraned`.
//!
//! Every surface request passes through [`SurfaceExposurePolicy`] authorization:
//! mutating calls always require a valid `Authorization: Terrane` token plus a
//! request-bound `Terrane-Proof` carrying [`Verb::Commit`], while read calls
//! require [`Verb::Read`] unless the exposure is explicitly configured for
//! public read-only access.

use std::collections::BTreeMap;
use std::io::Read as _;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use base64::Engine as _;
use prost::Message as _;
use serde::Deserialize;
use serde_json::json;
use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, Proof, ReplayCache, Verb, authorize,
    parse_authorization_header_within_limits,
};
use terrane_cache_core::layout::InMemoryContents;
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_surfaces::actions::{self, Upload as ActionsUpload};
use terrane_surfaces::nix::{self, Config as NixConfig, NixState, ProductionDecompressor};
use terrane_surfaces::oci::{
    self, Call as OciCall, DEFAULT_MEDIA_TYPE, OciError, OciNames, Reference as OciReference,
    Request as OciRequest, Response as OciResponse, parse_manifest_metadata,
};
use terrane_surfaces::reapi::{
    self, BlobDigest, Call as ReapiCall, Capabilities, Compressor, Config as ReapiConfig,
    DigestAlg, Op as ReapiOp, Request as ReapiRequest, Response as ReapiResponse,
    extract_action_result_outputs_bytes,
};
use terrane_surfaces::reapi_proto::{
    self, ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
    BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry,
    COMPRESSOR_IDENTITY, COMPRESSOR_ZSTD, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GRPC_INTERNAL, GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND, GRPC_OK, GRPC_PERMISSION_DENIED,
    GRPC_UNAUTHENTICATED, GRPC_UNIMPLEMENTED, GetActionResultRequest, GetCapabilitiesRequest,
    ProtoDigest, ProtoStatus, QueryWriteStatusRequest, QueryWriteStatusResponse, ReadRequest,
    ReadResponse, ServerCapabilities, UpdateActionResultRequest, WriteRequest, WriteResponse,
    digest_alg_from_proto,
};

/// Maximum aggregate batch size advertised in REAPI `CacheCapabilities` (64 MiB).
const REAPI_MAX_BATCH_BYTES: i64 = 64 * 1024 * 1024;

/// Access-control policy attached to one mounted protocol surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceExposurePolicy {
    /// Disclosure domain authorized by tokens targeting this surface.
    pub domain: Domain,
    /// Optional ref path components (e.g. `["heads", "cache"]`) bound to this exposure.
    pub ref_path: Option<Vec<Vec<u8>>>,
    /// Whether unauthenticated read requests are allowed (true only for public exposures).
    pub public_read: bool,
    /// Whether mutating requests are permitted on this exposure.
    pub writable: bool,
}

impl Default for SurfaceExposurePolicy {
    fn default() -> Self {
        Self {
            domain: Domain::Public,
            ref_path: None,
            public_read: true,
            writable: true,
        }
    }
}

/// Per-request cryptographic verification context supplied by `terraned`.
pub struct SurfaceAuthContext<'a, F>
where
    F: Fn(&Domain, &[Vec<u8>]) -> u64,
{
    /// Configured Ed25519 issuer public keys.
    pub issuers: &'a [Vec<u8>],
    /// Monotonic proof replay cache shared with the gateway.
    pub replay: &'a mut ReplayCache,
    /// Current fencing epoch lookup for `(domain, ref_path)`.
    pub epochs: F,
    /// Current wall-clock time in Unix seconds.
    pub now: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthCheckError {
    Unauthenticated,
    Forbidden,
}

/// Active chunked OCI blob upload session.
#[derive(Debug, Clone)]
pub struct OciUploadSession {
    /// Repository name (`library/app`).
    pub repo: String,
    /// Accumulated uploaded bytes.
    pub data: Vec<u8>,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Active GitHub Actions v2 upload session wrapping [`ActionsUpload`].
#[derive(Debug, Clone)]
pub struct ActionsUploadSession {
    /// Staged block-addressed upload.
    pub upload: ActionsUpload,
    /// Committed ordered block list from `comp=blocklist`, if received.
    pub block_list: Option<Vec<Vec<u8>>>,
    /// Insertion-order list of staged block IDs for fallback if `blocklist` is omitted.
    pub staged_order: Vec<Vec<u8>>,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Mutable state backing all protocol surfaces mounted on `terraned`.
#[derive(Debug, Clone)]
pub struct SurfaceRegistry {
    /// Nix binary-cache configuration.
    pub nix_config: NixConfig,
    /// Nix binary-cache staging state and canonical tree.
    pub nix_state: NixState,
    /// Content store backing the Nix surface tree.
    pub nix_contents: InMemoryContents,
    /// Authorization policy for the Nix surface.
    pub nix_policy: SurfaceExposurePolicy,

    /// REAPI v2 instance configuration.
    pub reapi_config: ReapiConfig,
    /// Canonical tree backing the REAPI v2 CAS and Action Cache.
    pub reapi_tree: Node,
    /// Content store backing the REAPI surface tree.
    pub reapi_contents: InMemoryContents,
    /// Active REAPI ByteStream uploads keyed by `resource_name`.
    pub reapi_uploads: BTreeMap<String, Vec<u8>>,
    /// Authorization policy for the REAPI surface.
    pub reapi_policy: SurfaceExposurePolicy,

    /// Canonical tree backing the OCI Distribution v1.1 surface.
    pub oci_tree: Node,
    /// Content store backing the OCI surface tree.
    pub oci_contents: InMemoryContents,
    /// Active chunked OCI blob upload sessions keyed by session UUID.
    pub oci_uploads: BTreeMap<String, OciUploadSession>,
    /// Monotonic counter for generating OCI upload session IDs.
    pub next_oci_upload_id: u64,
    /// Authorization policy for the OCI surface.
    pub oci_policy: SurfaceExposurePolicy,

    /// Canonical tree backing the GitHub Actions Cache v2 surface.
    pub actions_tree: Node,
    /// Content store backing the Actions surface tree.
    pub actions_contents: InMemoryContents,
    /// Active Actions upload reservations keyed by numeric upload ID.
    pub actions_uploads: BTreeMap<u64, ActionsUploadSession>,
    /// Download tokens keyed by numeric download ID -> `(version, normalized_key)`.
    pub actions_downloads: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    /// Recorded commit timestamps per `(version, normalized_key)` for accurate restore ordering.
    pub actions_entry_times: BTreeMap<(Vec<u8>, Vec<u8>), u64>,
    /// Next monotonically increasing Actions upload/download ID.
    pub next_actions_id: u64,
    /// Authorization policy for the Actions surface.
    pub actions_policy: SurfaceExposurePolicy,

    /// Configured incomplete-upload staging age in seconds.
    pub staging_age: u64,
}

impl Default for SurfaceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SurfaceRegistry {
    /// Creates an empty surface registry with default surface configurations.
    #[must_use]
    pub fn new() -> Self {
        let nix_config = NixConfig::default();
        let nix_contents = InMemoryContents::default();
        let nix_state = NixState::new(&nix_config, &nix_contents, Node::empty_dir(), 0);
        Self {
            nix_config,
            nix_state,
            nix_contents,
            nix_policy: SurfaceExposurePolicy::default(),
            reapi_config: ReapiConfig::default(),
            reapi_tree: Node::empty_dir(),
            reapi_contents: InMemoryContents::default(),
            reapi_uploads: BTreeMap::new(),
            reapi_policy: SurfaceExposurePolicy::default(),
            oci_tree: Node::empty_dir(),
            oci_contents: InMemoryContents::default(),
            oci_uploads: BTreeMap::new(),
            next_oci_upload_id: 1,
            oci_policy: SurfaceExposurePolicy::default(),
            actions_tree: Node::empty_dir(),
            actions_contents: InMemoryContents::default(),
            actions_uploads: BTreeMap::new(),
            actions_downloads: BTreeMap::new(),
            actions_entry_times: BTreeMap::new(),
            next_actions_id: 1,
            actions_policy: SurfaceExposurePolicy::default(),
            staging_age: nix::STAGING_LIMIT,
        }
    }

    /// Verifies authentication and authorization for one surface request.
    fn check_auth<F>(
        policy: &SurfaceExposurePolicy,
        verb: Verb,
        method: &Method,
        raw_target: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Result<(), AuthCheckError>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        if verb == Verb::Commit && !policy.writable {
            return Err(AuthCheckError::Forbidden);
        }

        let has_auth_header = headers.contains_key(header::AUTHORIZATION);
        if verb == Verb::Read && policy.public_read && !has_auth_header {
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
        let proof = Proof::parse_header(proof_hdr.as_bytes())
            .map_err(|_| AuthCheckError::Unauthenticated)?;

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

        let authz_req = AuthzRequest {
            domain: policy.domain.clone(),
            ref_name: policy.ref_path.clone(),
            verb,
        };

        if !token.scope().permits(auth.now, &auth.epochs, &authz_req) {
            return Err(AuthCheckError::Forbidden);
        }

        if !authorize(
            &scheme,
            auth.issuers,
            auth.now,
            &auth.epochs,
            &token,
            &authz_req,
            &proof.signature,
        ) {
            return Err(AuthCheckError::Unauthenticated);
        }

        let _ = auth
            .replay
            .record(auth.now, proof.timestamp, proof.nonce.clone());
        Ok(())
    }

    /// Attempts to handle a raw HTTP request on one of the configured protocol
    /// surfaces, returning `None` if the path does not belong to any surface.
    #[allow(clippy::too_many_arguments)]
    pub fn try_handle<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Option<Response<Body>>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        if raw_path == "/reapi/v2/capabilities" {
            return Some(
                self.handle_reapi_capabilities_json(method, raw_target, headers, body, auth),
            );
        }
        if raw_path.starts_with("/build.bazel.remote.execution.v2.")
            || raw_path.starts_with("/google.bytestream.ByteStream/")
        {
            return Some(self.handle_reapi_grpc(method, raw_target, raw_path, headers, body, auth));
        }
        if raw_path == "/v2" || raw_path == "/v2/" || raw_path.starts_with("/v2/") {
            return Some(
                self.handle_oci(method, raw_target, raw_path, raw_query, headers, body, auth),
            );
        }
        if raw_path.starts_with("/twirp/github.actions.results.api.v1.CacheService/")
            || raw_path.starts_with("/_terrane/actions-upload/")
            || raw_path.starts_with("/_terrane/actions-download/")
            || raw_path.starts_with("/_apis/artifactcache/")
        {
            return Some(
                self.handle_actions(method, raw_target, raw_path, raw_query, headers, body, auth),
            );
        }
        if raw_path == "/nix-cache-info"
            || raw_path.starts_with("/nar/")
            || raw_path.ends_with(".narinfo")
        {
            return Some(self.handle_nix(method, raw_target, raw_path, headers, body, auth));
        }
        None
    }

    // -------------------------------------------------------------------------
    // Nix binary cache surface
    // -------------------------------------------------------------------------

    fn handle_nix<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        let nix_method = match *method {
            Method::GET => nix::Method::Get,
            Method::HEAD => nix::Method::Head,
            Method::PUT => nix::Method::Put,
            Method::DELETE => nix::Method::Delete,
            _ => {
                return status_response(StatusCode::METHOD_NOT_ALLOWED, "text/plain", Vec::new());
            }
        };

        let required_verb = match nix_method {
            nix::Method::Get | nix::Method::Head => Verb::Read,
            nix::Method::Put | nix::Method::Delete => Verb::Commit,
        };
        if let Err(err) = Self::check_auth(
            &self.nix_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
        ) {
            return auth_error_http(err);
        }

        let decompressor = ProductionDecompressor::default();
        let mut ticked = nix::tick(auth.now, self.nix_state.clone());
        let age = u128::from(self.staging_age);
        let now_u128 = u128::from(auth.now);
        ticked
            .nars
            .retain(|(_, _, at)| now_u128 < u128::from(*at) + age);
        ticked
            .infos
            .retain(|(_, at)| now_u128 < u128::from(*at) + age);

        let (resp, next_state) = nix::request(
            &self.nix_config,
            &mut self.nix_contents,
            &decompressor,
            nix_method,
            raw_path.as_bytes(),
            body,
            ticked,
        );
        self.nix_state = next_state;

        let status =
            StatusCode::from_u16(resp.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let content_type = if raw_path == "/nix-cache-info" {
            "text/x-nix-cache-info"
        } else if raw_path.ends_with(".narinfo") {
            "text/x-nix-narinfo"
        } else {
            "application/x-nix-archive"
        };

        let head_len: Option<u64> = if resp == nix::Response::Present {
            match nix::parse_target(raw_path.as_bytes()) {
                Some(nix::Target::CacheInfo) => {
                    Some(nix::cache_info(&self.nix_config).len() as u64)
                }
                Some(nix::Target::Narinfo(hash)) => {
                    nix::get_narinfo(&self.nix_contents, &self.nix_state.tree, &hash)
                        .map(|b| b.len() as u64)
                }
                Some(nix::Target::Nar { nar_hash, .. }) => self.nix_state.nar_index.nar_size(
                    &self.nix_config,
                    &self.nix_contents,
                    &self.nix_state.tree,
                    &nar_hash,
                ),
                None => None,
            }
        } else {
            None
        };

        let resp_body = match resp {
            nix::Response::Ok(bytes) => bytes,
            nix::Response::Present
            | nix::Response::Done
            | nix::Response::Absent
            | nix::Response::Refused(_)
            | nix::Response::Unsupported => Vec::new(),
        };

        let mut response = status_response(status, content_type, resp_body);
        if let Some(len) = head_len
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            response.headers_mut().insert(header::CONTENT_LENGTH, val);
        }
        response
    }

    // -------------------------------------------------------------------------
    // REAPI v2 JSON & gRPC surfaces
    // -------------------------------------------------------------------------

    fn handle_reapi_capabilities_json<F>(
        &self,
        method: &Method,
        raw_target: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        if *method != Method::GET {
            return status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/json",
                Vec::new(),
            );
        }
        if let Err(err) = Self::check_auth(
            &self.reapi_policy,
            Verb::Read,
            method,
            raw_target,
            headers,
            body,
            auth,
        ) {
            return auth_error_http(err);
        }
        let caps = Capabilities {
            instance_name: self.reapi_config.instance_name.clone(),
            digest_functions: DigestAlg::ALL.to_vec(),
            supported_compressors: vec![Compressor::Identity, Compressor::Zstd],
            action_cache_update_enabled: self.reapi_config.action_cache_update_enabled,
        };
        let payload = json!({
            "instanceName": String::from_utf8_lossy(&caps.instance_name),
            "digestFunctions": caps.digest_functions.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
            "supportedCompressors": caps.supported_compressors.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            "actionCacheUpdateEnabled": caps.action_cache_update_enabled,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        status_response(StatusCode::OK, "application/json", bytes)
    }

    fn handle_reapi_grpc<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        if *method != Method::POST {
            return status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/grpc",
                Vec::new(),
            );
        }

        let required_verb = match raw_path {
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities"
            | "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs"
            | "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs"
            | "/build.bazel.remote.execution.v2.ActionCache/GetActionResult"
            | "/google.bytestream.ByteStream/Read"
            | "/google.bytestream.ByteStream/QueryWriteStatus" => Verb::Read,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
            | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
            | "/google.bytestream.ByteStream/Write" => Verb::Commit,
            _ => return grpc_error(GRPC_UNIMPLEMENTED, "unknown REAPI method"),
        };

        if let Err(err) = Self::check_auth(
            &self.reapi_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
        ) {
            let (code, msg) = match err {
                AuthCheckError::Unauthenticated => (GRPC_UNAUTHENTICATED, "unauthenticated"),
                AuthCheckError::Forbidden => (GRPC_PERMISSION_DENIED, "permission denied"),
            };
            return grpc_error(code, msg);
        }

        let frames = match decode_grpc_frames(body) {
            Ok(frames) if !frames.is_empty() => frames,
            _ => {
                return grpc_error(
                    GRPC_INVALID_ARGUMENT,
                    "malformed gRPC length-prefixed frame",
                );
            }
        };

        match raw_path {
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities" => {
                let Ok(req) = GetCapabilitiesRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid GetCapabilitiesRequest");
                };
                if req.instance_name.as_bytes() != self.reapi_config.instance_name.as_slice() {
                    return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
                }
                let caps = reapi::capabilities(&self.reapi_config);
                let msg = ServerCapabilities::from_domain(&caps, REAPI_MAX_BATCH_BYTES);
                grpc_ok(&msg)
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs" => {
                let Ok(req) = FindMissingBlobsRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid FindMissingBlobsRequest");
                };
                let Some(alg) = digest_alg_from_proto(req.digest_function) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
                };
                let mut digests = Vec::with_capacity(req.blob_digests.len());
                for d in req.blob_digests {
                    let Some(blob) = d.into_blob(alg) else {
                        return grpc_error(GRPC_INVALID_ARGUMENT, "negative digest size");
                    };
                    digests.push(blob);
                }
                let call = ReapiRequest {
                    instance_name: req.instance_name.into_bytes(),
                    call: ReapiCall::FindMissing(digests),
                };
                let (resp, _) = reapi::serve(
                    &self.reapi_config,
                    &mut self.reapi_contents,
                    &|_| Vec::new(),
                    &call,
                    &self.reapi_tree,
                );
                match resp {
                    ReapiResponse::Missing(missing) => {
                        let msg = FindMissingBlobsResponse {
                            missing_blob_digests: missing
                                .iter()
                                .map(ProtoDigest::from_blob)
                                .collect(),
                        };
                        grpc_ok(&msg)
                    }
                    ReapiResponse::Refused(err) => grpc_from_reapi_err(err),
                    _ => grpc_error(GRPC_INTERNAL, "unexpected response"),
                }
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs" => {
                let Ok(req) = BatchReadBlobsRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid BatchReadBlobsRequest");
                };
                if req.instance_name.as_bytes() != self.reapi_config.instance_name.as_slice() {
                    return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
                }
                let Some(alg) = digest_alg_from_proto(req.digest_function) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
                };
                let prefer_zstd = req.acceptable_compressors.contains(&COMPRESSOR_ZSTD);
                let mut responses = Vec::with_capacity(req.digests.len());
                for proto_d in req.digests {
                    let Some(blob) = proto_d.clone().into_blob(alg) else {
                        responses.push(BatchReadBlobsResponseEntry {
                            digest: Some(proto_d),
                            data: Vec::new(),
                            status: Some(ProtoStatus::error(
                                GRPC_INVALID_ARGUMENT,
                                "negative digest size",
                            )),
                            compressor: COMPRESSOR_IDENTITY,
                        });
                        continue;
                    };
                    match reapi::read_blob(&self.reapi_contents, &self.reapi_tree, &blob) {
                        Some(raw) => {
                            let (data, compressor) = if prefer_zstd {
                                match zstd::stream::encode_all(raw.as_slice(), 3) {
                                    Ok(comp) => (comp, COMPRESSOR_ZSTD),
                                    Err(_) => (raw, COMPRESSOR_IDENTITY),
                                }
                            } else {
                                (raw, COMPRESSOR_IDENTITY)
                            };
                            responses.push(BatchReadBlobsResponseEntry {
                                digest: Some(proto_d),
                                data,
                                status: Some(ProtoStatus::ok()),
                                compressor,
                            });
                        }
                        None => responses.push(BatchReadBlobsResponseEntry {
                            digest: Some(proto_d),
                            data: Vec::new(),
                            status: Some(ProtoStatus::error(GRPC_NOT_FOUND, "blob not found")),
                            compressor: COMPRESSOR_IDENTITY,
                        }),
                    }
                }
                grpc_ok(&BatchReadBlobsResponse { responses })
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs" => {
                let Ok(req) = BatchUpdateBlobsRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid BatchUpdateBlobsRequest");
                };
                if req.instance_name.as_bytes() != self.reapi_config.instance_name.as_slice() {
                    return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
                }
                let Some(alg) = digest_alg_from_proto(req.digest_function) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
                };
                let mut responses = Vec::with_capacity(req.requests.len());
                for entry in req.requests {
                    let proto_d = entry.digest.clone();
                    let Some(blob_digest) = entry.digest.and_then(|d| d.into_blob(alg)) else {
                        responses.push(BatchUpdateBlobsResponseEntry {
                            digest: proto_d,
                            status: Some(ProtoStatus::error(
                                GRPC_INVALID_ARGUMENT,
                                "missing or invalid digest",
                            )),
                        });
                        continue;
                    };
                    let raw = match entry.compressor {
                        COMPRESSOR_IDENTITY => entry.data,
                        COMPRESSOR_ZSTD => {
                            let Ok(decoder) =
                                zstd::stream::read::Decoder::new(entry.data.as_slice())
                            else {
                                responses.push(BatchUpdateBlobsResponseEntry {
                                    digest: proto_d,
                                    status: Some(ProtoStatus::error(
                                        GRPC_INVALID_ARGUMENT,
                                        "invalid zstd stream",
                                    )),
                                });
                                continue;
                            };
                            let limit = blob_digest.size.saturating_add(1);
                            let mut out = Vec::new();
                            if decoder.take(limit).read_to_end(&mut out).is_err()
                                || out.len() as u64 != blob_digest.size
                            {
                                responses.push(BatchUpdateBlobsResponseEntry {
                                    digest: proto_d,
                                    status: Some(ProtoStatus::error(
                                        GRPC_INVALID_ARGUMENT,
                                        "zstd decompression failed or size mismatch",
                                    )),
                                });
                                continue;
                            }
                            out
                        }
                        _ => {
                            responses.push(BatchUpdateBlobsResponseEntry {
                                digest: proto_d,
                                status: Some(ProtoStatus::error(
                                    GRPC_INVALID_ARGUMENT,
                                    "unsupported compressor",
                                )),
                            });
                            continue;
                        }
                    };
                    match reapi::apply(
                        &mut self.reapi_contents,
                        &ReapiOp::WriteBlob {
                            digest: blob_digest,
                            bytes: raw,
                        },
                        &self.reapi_tree,
                    ) {
                        Ok(next_tree) => {
                            self.reapi_tree = next_tree;
                            responses.push(BatchUpdateBlobsResponseEntry {
                                digest: proto_d,
                                status: Some(ProtoStatus::ok()),
                            });
                        }
                        Err(err) => {
                            responses.push(BatchUpdateBlobsResponseEntry {
                                digest: proto_d,
                                status: Some(ProtoStatus::error(
                                    reapi_err_to_grpc_code(err),
                                    err.to_string(),
                                )),
                            });
                        }
                    }
                }
                grpc_ok(&BatchUpdateBlobsResponse { responses })
            }
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult" => {
                let Ok(req) = GetActionResultRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid GetActionResultRequest");
                };
                if req.instance_name.as_bytes() != self.reapi_config.instance_name.as_slice() {
                    return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
                }
                let Some(alg) = digest_alg_from_proto(req.digest_function) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
                };
                let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
                };
                let raw = reapi::get_action_result(
                    &self.reapi_contents,
                    &self.reapi_tree,
                    &|raw_ar| {
                        extract_action_result_outputs_bytes(
                            alg,
                            raw_ar,
                            &self.reapi_contents,
                            &self.reapi_tree,
                        )
                    },
                    &action,
                );
                match raw {
                    Some(bytes) => grpc_ok_raw(&bytes),
                    None => grpc_error(GRPC_NOT_FOUND, "action result not found"),
                }
            }
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult" => {
                let Ok(req) = UpdateActionResultRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid UpdateActionResultRequest");
                };
                let Some(alg) = digest_alg_from_proto(req.digest_function) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
                };
                let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
                };
                let action_result = req.action_result.unwrap_or_default();
                let encoded_ar = action_result.encode_to_vec();
                let call = ReapiRequest {
                    instance_name: req.instance_name.into_bytes(),
                    call: ReapiCall::Write(ReapiOp::UpdateActionResult {
                        action,
                        result: encoded_ar,
                    }),
                };
                let (resp, next_tree) = reapi::serve(
                    &self.reapi_config,
                    &mut self.reapi_contents,
                    &|_| Vec::new(),
                    &call,
                    &self.reapi_tree,
                );
                match resp {
                    ReapiResponse::Written => {
                        self.reapi_tree = next_tree;
                        grpc_ok(&action_result)
                    }
                    ReapiResponse::Refused(err) => grpc_from_reapi_err(err),
                    _ => grpc_error(GRPC_INTERNAL, "unexpected response"),
                }
            }
            "/google.bytestream.ByteStream/Read" => {
                let Ok(req) = ReadRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid ByteStream ReadRequest");
                };
                let Some((instance, alg, digest, zstd_compressed)) =
                    parse_bytestream_read_resource(&req.resource_name)
                else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid ByteStream resource_name");
                };
                if instance.as_bytes() != self.reapi_config.instance_name.as_slice() {
                    return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
                }
                let _ = alg;
                let Some(raw) = reapi::read_blob(&self.reapi_contents, &self.reapi_tree, &digest)
                else {
                    return grpc_error(GRPC_NOT_FOUND, "blob not found");
                };
                let payload = if zstd_compressed {
                    match zstd::stream::encode_all(raw.as_slice(), 3) {
                        Ok(c) => c,
                        Err(_) => return grpc_error(GRPC_INTERNAL, "zstd encode failed"),
                    }
                } else {
                    raw
                };
                let Ok(offset) = usize::try_from(req.read_offset) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_offset");
                };
                if offset > payload.len() {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "read_offset past end");
                }
                let slice = if req.read_limit > 0 {
                    let limit = usize::try_from(req.read_limit).unwrap_or(usize::MAX);
                    let end = offset.saturating_add(limit).min(payload.len());
                    payload[offset..end].to_vec()
                } else {
                    payload[offset..].to_vec()
                };
                grpc_ok(&ReadResponse { data: slice })
            }
            "/google.bytestream.ByteStream/Write" => {
                let mut resource_name = String::new();
                let mut finished = false;
                for frame in frames {
                    let Ok(req) = WriteRequest::decode(frame) else {
                        return grpc_error(
                            GRPC_INVALID_ARGUMENT,
                            "invalid ByteStream WriteRequest",
                        );
                    };
                    if !req.resource_name.is_empty() {
                        resource_name = req.resource_name;
                    }
                    if resource_name.is_empty() {
                        return grpc_error(GRPC_INVALID_ARGUMENT, "missing resource_name");
                    }
                    let buf = self.reapi_uploads.entry(resource_name.clone()).or_default();
                    let Ok(offset) = usize::try_from(req.write_offset) else {
                        return grpc_error(GRPC_INVALID_ARGUMENT, "negative write_offset");
                    };
                    if offset != buf.len() {
                        return grpc_error(GRPC_INVALID_ARGUMENT, "out-of-order write_offset");
                    }
                    buf.extend_from_slice(&req.data);
                    if req.finish_write {
                        finished = true;
                        break;
                    }
                }
                let committed_len = self.reapi_uploads.get(&resource_name).map_or(0, Vec::len);
                if finished {
                    let Some((instance, digest, zstd_compressed)) =
                        parse_bytestream_write_resource(&resource_name)
                    else {
                        self.reapi_uploads.remove(&resource_name);
                        return grpc_error(GRPC_INVALID_ARGUMENT, "invalid write resource_name");
                    };
                    if instance.as_bytes() != self.reapi_config.instance_name.as_slice() {
                        self.reapi_uploads.remove(&resource_name);
                        return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
                    }
                    let uploaded = self
                        .reapi_uploads
                        .remove(&resource_name)
                        .unwrap_or_default();
                    let raw = if zstd_compressed {
                        let Ok(decoder) = zstd::stream::read::Decoder::new(uploaded.as_slice())
                        else {
                            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid zstd stream");
                        };
                        let mut out = Vec::new();
                        if decoder
                            .take(digest.size.saturating_add(1))
                            .read_to_end(&mut out)
                            .is_err()
                        {
                            return grpc_error(GRPC_INVALID_ARGUMENT, "zstd decode failed");
                        }
                        out
                    } else {
                        uploaded
                    };
                    let committed_size = i64::try_from(raw.len()).unwrap_or(i64::MAX);
                    match reapi::apply(
                        &mut self.reapi_contents,
                        &ReapiOp::WriteBlob { digest, bytes: raw },
                        &self.reapi_tree,
                    ) {
                        Ok(next_tree) => {
                            self.reapi_tree = next_tree;
                            grpc_ok(&WriteResponse { committed_size })
                        }
                        Err(err) => grpc_from_reapi_err(err),
                    }
                } else {
                    grpc_ok(&WriteResponse {
                        committed_size: i64::try_from(committed_len).unwrap_or(i64::MAX),
                    })
                }
            }
            "/google.bytestream.ByteStream/QueryWriteStatus" => {
                let Ok(req) = QueryWriteStatusRequest::decode(frames[0]) else {
                    return grpc_error(GRPC_INVALID_ARGUMENT, "invalid QueryWriteStatusRequest");
                };
                if let Some(buf) = self.reapi_uploads.get(&req.resource_name) {
                    return grpc_ok(&QueryWriteStatusResponse {
                        committed_size: i64::try_from(buf.len()).unwrap_or(i64::MAX),
                        complete: false,
                    });
                }
                if let Some((instance, digest, _)) =
                    parse_bytestream_write_resource(&req.resource_name)
                    && instance.as_bytes() == self.reapi_config.instance_name.as_slice()
                    && reapi::blob_exists(&self.reapi_contents, &self.reapi_tree, &digest)
                {
                    return grpc_ok(&QueryWriteStatusResponse {
                        committed_size: i64::try_from(digest.size).unwrap_or(i64::MAX),
                        complete: true,
                    });
                }
                grpc_error(GRPC_NOT_FOUND, "upload not found")
            }
            _ => grpc_error(GRPC_UNIMPLEMENTED, "unknown REAPI method"),
        }
    }

    // -------------------------------------------------------------------------
    // OCI Distribution Spec v1.1 surface
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn handle_oci<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        let required_verb = match *method {
            Method::GET | Method::HEAD => Verb::Read,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE => Verb::Commit,
            _ => {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "method not allowed",
                );
            }
        };

        if let Err(err) = Self::check_auth(
            &self.oci_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
        ) {
            return match err {
                AuthCheckError::Unauthenticated => oci_error_response(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "authentication required",
                ),
                AuthCheckError::Forbidden => oci_error_response(
                    StatusCode::FORBIDDEN,
                    "DENIED",
                    "requested access is denied",
                ),
            };
        }

        if raw_path == "/v2" || raw_path == "/v2/" {
            if *method != Method::GET && *method != Method::HEAD {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "only GET and HEAD allowed on /v2/",
                );
            }
            let payload = if *method == Method::HEAD {
                Vec::new()
            } else {
                b"{}".to_vec()
            };
            let mut resp = status_response(StatusCode::OK, "application/json", payload);
            add_oci_api_version(&mut resp);
            return resp;
        }

        let Some(rest) = raw_path.strip_prefix("/v2/") else {
            return oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown route");
        };

        // Tags listing: GET /v2/<repo>/tags/list[?n=&last=]
        if let Some(repo) = rest.strip_suffix("/tags/list") {
            if *method != Method::GET {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "only GET allowed on tags/list",
                );
            }
            if !OciNames::valid_repo(repo.as_bytes()) {
                return oci_error_from_domain(OciError::NameInvalid);
            }
            let repo_key = OciNames::repo_key(repo.as_bytes());
            let mut tags: Vec<String> = oci::tags(&self.oci_tree, &repo_key)
                .into_iter()
                .map(|t| String::from_utf8_lossy(&t).into_owned())
                .collect();
            let params = parse_query_params(raw_query);
            if let Some(last) = params.get("last") {
                tags.retain(|t| t.as_str() > last.as_str());
            }
            if let Some(n_raw) = params.get("n")
                && let Ok(n) = n_raw.parse::<usize>()
            {
                tags.truncate(n);
            }
            let payload = json!({ "name": repo, "tags": tags });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let mut resp = status_response(StatusCode::OK, "application/json", bytes);
            add_oci_api_version(&mut resp);
            return resp;
        }

        // Referrers API: GET /v2/<repo>/referrers/<digest>
        if let Some((repo, digest)) = rest.rsplit_once("/referrers/") {
            if *method != Method::GET {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "only GET allowed on referrers",
                );
            }
            let call = OciCall {
                repo: repo.as_bytes().to_vec(),
                request: OciRequest::Referrers {
                    subject: digest.as_bytes().to_vec(),
                },
            };
            let (resp, _) = oci::serve(&mut self.oci_contents, &call, &self.oci_tree);
            return match resp {
                OciResponse::Referrers(refs) => {
                    let descriptors: Vec<serde_json::Value> = refs
                        .into_iter()
                        .map(|r| {
                            json!({
                                "mediaType": String::from_utf8_lossy(&r.media_type),
                                "digest": String::from_utf8_lossy(&r.digest),
                                "size": r.size,
                            })
                        })
                        .collect();
                    let payload = json!({
                        "schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "manifests": descriptors,
                    });
                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    let mut http_resp = status_response(
                        StatusCode::OK,
                        "application/vnd.oci.image.index.v1+json",
                        bytes,
                    );
                    add_oci_api_version(&mut http_resp);
                    http_resp
                }
                OciResponse::Refused(err) => oci_error_from_domain(err),
                _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
            };
        }

        // Blob upload initiation: POST /v2/<repo>/blobs/uploads/ (or /blobs/uploads)
        if let Some(repo) = rest
            .strip_suffix("/blobs/uploads/")
            .or_else(|| rest.strip_suffix("/blobs/uploads"))
        {
            if *method != Method::POST {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "only POST allowed to start blob upload",
                );
            }
            if !OciNames::valid_repo(repo.as_bytes()) {
                return oci_error_from_domain(OciError::NameInvalid);
            }
            let params = parse_query_params(raw_query);

            // Cross-repository mount: ?mount=<digest>&from=<source>
            if let Some(mount_digest) = params.get("mount")
                && let Some(from_repo) = params.get("from")
            {
                let call = OciCall {
                    repo: repo.as_bytes().to_vec(),
                    request: OciRequest::MountBlob {
                        source: from_repo.as_bytes().to_vec(),
                        digest: mount_digest.as_bytes().to_vec(),
                    },
                };
                let (resp, _) = oci::serve(&mut self.oci_contents, &call, &self.oci_tree);
                return match resp {
                    OciResponse::Mounted => {
                        let mut r =
                            status_response(StatusCode::CREATED, "application/json", Vec::new());
                        add_oci_api_version(&mut r);
                        set_header(
                            &mut r,
                            header::LOCATION,
                            &format!("/v2/{repo}/blobs/{mount_digest}"),
                        );
                        set_header(
                            &mut r,
                            HeaderName::from_static("docker-content-digest"),
                            mount_digest,
                        );
                        r
                    }
                    OciResponse::UploadFallback => self.start_oci_upload_session(repo, auth.now),
                    OciResponse::Refused(err) => oci_error_from_domain(err),
                    _ => oci_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "UNKNOWN",
                        "unexpected",
                    ),
                };
            }

            // Monolithic upload: POST /v2/<repo>/blobs/uploads/?digest=<digest>
            if let Some(digest) = params.get("digest") {
                let call = OciCall {
                    repo: repo.as_bytes().to_vec(),
                    request: OciRequest::PutBlob {
                        digest: digest.as_bytes().to_vec(),
                        bytes: body.to_vec(),
                    },
                };
                let (resp, next_tree) = oci::serve(&mut self.oci_contents, &call, &self.oci_tree);
                return match resp {
                    OciResponse::Created(created) => {
                        self.oci_tree = next_tree;
                        let digest_str = String::from_utf8_lossy(&created);
                        let mut r =
                            status_response(StatusCode::CREATED, "application/json", Vec::new());
                        add_oci_api_version(&mut r);
                        set_header(
                            &mut r,
                            header::LOCATION,
                            &format!("/v2/{repo}/blobs/{digest_str}"),
                        );
                        set_header(
                            &mut r,
                            HeaderName::from_static("docker-content-digest"),
                            &digest_str,
                        );
                        r
                    }
                    OciResponse::Refused(err) => oci_error_from_domain(err),
                    _ => oci_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "UNKNOWN",
                        "unexpected",
                    ),
                };
            }

            return self.start_oci_upload_session(repo, auth.now);
        }

        // Active upload session operations: PATCH / PUT / GET / DELETE /v2/<repo>/blobs/uploads/<uuid>
        if let Some((repo, uuid)) = rest.rsplit_once("/blobs/uploads/") {
            if !OciNames::valid_repo(repo.as_bytes()) {
                return oci_error_from_domain(OciError::NameInvalid);
            }
            match *method {
                Method::GET => {
                    let Some(session) = self.oci_uploads.get(uuid) else {
                        return oci_error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UPLOAD_UNKNOWN",
                            "upload session not found",
                        );
                    };
                    if session.repo != repo {
                        return oci_error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UPLOAD_UNKNOWN",
                            "upload session repo mismatch",
                        );
                    }
                    let range = format_upload_range(session.data.len());
                    let mut r =
                        status_response(StatusCode::NO_CONTENT, "application/json", Vec::new());
                    add_oci_api_version(&mut r);
                    set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), uuid);
                    set_header(&mut r, header::RANGE, &range);
                    return r;
                }
                Method::PATCH => {
                    let Some(session) = self.oci_uploads.get_mut(uuid) else {
                        return oci_error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UPLOAD_UNKNOWN",
                            "upload session not found",
                        );
                    };
                    if session.repo != repo {
                        return oci_error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UPLOAD_UNKNOWN",
                            "upload session repo mismatch",
                        );
                    }
                    session.data.extend_from_slice(body);
                    let range = format_upload_range(session.data.len());
                    let mut r =
                        status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
                    add_oci_api_version(&mut r);
                    set_header(
                        &mut r,
                        header::LOCATION,
                        &format!("/v2/{repo}/blobs/uploads/{uuid}"),
                    );
                    set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), uuid);
                    set_header(&mut r, header::RANGE, &range);
                    return r;
                }
                Method::PUT => {
                    let params = parse_query_params(raw_query);
                    let Some(digest) = params.get("digest") else {
                        return oci_error_response(
                            StatusCode::BAD_REQUEST,
                            "DIGEST_INVALID",
                            "missing required digest query parameter",
                        );
                    };
                    let Some(mut session) = self.oci_uploads.remove(uuid) else {
                        return oci_error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UPLOAD_UNKNOWN",
                            "upload session not found",
                        );
                    };
                    if session.repo != repo {
                        self.oci_uploads.insert(uuid.to_owned(), session);
                        return oci_error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UPLOAD_UNKNOWN",
                            "upload session repo mismatch",
                        );
                    }
                    session.data.extend_from_slice(body);
                    let call = OciCall {
                        repo: repo.as_bytes().to_vec(),
                        request: OciRequest::PutBlob {
                            digest: digest.as_bytes().to_vec(),
                            bytes: session.data,
                        },
                    };
                    let (resp, next_tree) =
                        oci::serve(&mut self.oci_contents, &call, &self.oci_tree);
                    return match resp {
                        OciResponse::Created(created) => {
                            self.oci_tree = next_tree;
                            let digest_str = String::from_utf8_lossy(&created);
                            let mut r = status_response(
                                StatusCode::CREATED,
                                "application/json",
                                Vec::new(),
                            );
                            add_oci_api_version(&mut r);
                            set_header(
                                &mut r,
                                header::LOCATION,
                                &format!("/v2/{repo}/blobs/{digest_str}"),
                            );
                            set_header(
                                &mut r,
                                HeaderName::from_static("docker-content-digest"),
                                &digest_str,
                            );
                            r
                        }
                        OciResponse::Refused(err) => oci_error_from_domain(err),
                        _ => oci_error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "UNKNOWN",
                            "unexpected",
                        ),
                    };
                }
                Method::DELETE => {
                    if self.oci_uploads.remove(uuid).is_some() {
                        let mut r =
                            status_response(StatusCode::NO_CONTENT, "application/json", Vec::new());
                        add_oci_api_version(&mut r);
                        return r;
                    }
                    return oci_error_response(
                        StatusCode::NOT_FOUND,
                        "BLOB_UPLOAD_UNKNOWN",
                        "upload session not found",
                    );
                }
                _ => {
                    return oci_error_response(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "UNSUPPORTED",
                        "unsupported upload method",
                    );
                }
            }
        }

        // Blob access: GET | HEAD | DELETE /v2/<repo>/blobs/<digest>
        if let Some((repo, digest)) = rest.rsplit_once("/blobs/") {
            let request = match *method {
                Method::HEAD => OciRequest::HeadBlob {
                    digest: digest.as_bytes().to_vec(),
                },
                Method::GET => OciRequest::GetBlob {
                    digest: digest.as_bytes().to_vec(),
                },
                Method::DELETE => OciRequest::DeleteBlob {
                    digest: digest.as_bytes().to_vec(),
                },
                _ => {
                    return oci_error_response(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "UNSUPPORTED",
                        "method not allowed on blob",
                    );
                }
            };
            let call = OciCall {
                repo: repo.as_bytes().to_vec(),
                request,
            };
            let (resp, next_tree) = oci::serve(&mut self.oci_contents, &call, &self.oci_tree);
            return match resp {
                OciResponse::Found(size) => {
                    let mut r =
                        status_response(StatusCode::OK, "application/octet-stream", Vec::new());
                    add_oci_api_version(&mut r);
                    set_header(&mut r, header::CONTENT_LENGTH, &size.to_string());
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        digest,
                    );
                    r
                }
                OciResponse::Blob(bytes) => {
                    let len = bytes.len();
                    let mut r = status_response(StatusCode::OK, "application/octet-stream", bytes);
                    add_oci_api_version(&mut r);
                    set_header(&mut r, header::CONTENT_LENGTH, &len.to_string());
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        digest,
                    );
                    r
                }
                OciResponse::Deleted => {
                    self.oci_tree = next_tree;
                    let mut r =
                        status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
                    add_oci_api_version(&mut r);
                    r
                }
                OciResponse::Refused(err) => oci_error_from_domain(err),
                _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
            };
        }

        // Manifest operations: GET | HEAD | PUT | DELETE /v2/<repo>/manifests/<ref>
        if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
            let is_digest = OciNames::parse_digest(reference.as_bytes()).is_some();
            let oci_ref = if is_digest {
                OciReference::Digest(reference.as_bytes().to_vec())
            } else {
                OciReference::Tag(reference.as_bytes().to_vec())
            };

            let request = match *method {
                Method::HEAD => OciRequest::HeadManifest { reference: oci_ref },
                Method::GET => OciRequest::GetManifest { reference: oci_ref },
                Method::PUT => {
                    let meta = match parse_manifest_metadata(body) {
                        Ok(m) => m,
                        Err(err) => return oci_error_from_domain(err),
                    };
                    let media_type = headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.split(';').next().unwrap_or(s).trim().as_bytes().to_vec())
                        .filter(|v| !v.is_empty())
                        .or(meta.media_type)
                        .unwrap_or_else(|| DEFAULT_MEDIA_TYPE.to_vec());
                    OciRequest::PutManifest {
                        reference: oci_ref,
                        bytes: body.to_vec(),
                        media_type,
                        refs: meta.refs,
                        manifest_refs: meta.manifest_refs,
                        subject: meta.subject,
                    }
                }
                Method::DELETE => {
                    if is_digest {
                        OciRequest::DeleteManifest {
                            digest: reference.as_bytes().to_vec(),
                        }
                    } else {
                        OciRequest::DeleteTag {
                            name: reference.as_bytes().to_vec(),
                        }
                    }
                }
                _ => {
                    return oci_error_response(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "UNSUPPORTED",
                        "method not allowed on manifest",
                    );
                }
            };

            let call = OciCall {
                repo: repo.as_bytes().to_vec(),
                request,
            };
            let (resp, next_tree) = oci::serve(&mut self.oci_contents, &call, &self.oci_tree);
            return match resp {
                OciResponse::ManifestHead {
                    digest,
                    size,
                    media_type,
                } => {
                    let ct = String::from_utf8(media_type).unwrap_or_else(|_| {
                        String::from_utf8_lossy(DEFAULT_MEDIA_TYPE).into_owned()
                    });
                    let digest_str = String::from_utf8_lossy(&digest);
                    let mut r = status_response(StatusCode::OK, &ct, Vec::new());
                    add_oci_api_version(&mut r);
                    set_header(&mut r, header::CONTENT_LENGTH, &size.to_string());
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        &digest_str,
                    );
                    r
                }
                OciResponse::Manifest {
                    digest,
                    bytes,
                    media_type,
                } => {
                    let ct = String::from_utf8(media_type).unwrap_or_else(|_| {
                        String::from_utf8_lossy(DEFAULT_MEDIA_TYPE).into_owned()
                    });
                    let digest_str = String::from_utf8_lossy(&digest);
                    let len = bytes.len();
                    let mut r = status_response(StatusCode::OK, &ct, bytes);
                    add_oci_api_version(&mut r);
                    set_header(&mut r, header::CONTENT_LENGTH, &len.to_string());
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        &digest_str,
                    );
                    r
                }
                OciResponse::Created(digest) => {
                    self.oci_tree = next_tree;
                    let digest_str = String::from_utf8_lossy(&digest);
                    let mut r =
                        status_response(StatusCode::CREATED, "application/json", Vec::new());
                    add_oci_api_version(&mut r);
                    set_header(
                        &mut r,
                        header::LOCATION,
                        &format!("/v2/{repo}/manifests/{digest_str}"),
                    );
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        &digest_str,
                    );
                    r
                }
                OciResponse::Deleted => {
                    self.oci_tree = next_tree;
                    let mut r =
                        status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
                    add_oci_api_version(&mut r);
                    r
                }
                OciResponse::Refused(err) => oci_error_from_domain(err),
                _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
            };
        }

        oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown OCI route")
    }

    fn start_oci_upload_session(&mut self, repo: &str, now: u64) -> Response<Body> {
        let id = self.next_oci_upload_id;
        self.next_oci_upload_id = self.next_oci_upload_id.saturating_add(1);
        let uuid = format!("upload-{id:016x}");
        self.oci_uploads.insert(
            uuid.clone(),
            OciUploadSession {
                repo: repo.to_owned(),
                data: Vec::new(),
                created_at: now,
            },
        );
        let mut r = status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
        add_oci_api_version(&mut r);
        set_header(
            &mut r,
            header::LOCATION,
            &format!("/v2/{repo}/blobs/uploads/{uuid}"),
        );
        set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), &uuid);
        set_header(&mut r, header::RANGE, "0-0");
        r
    }

    // -------------------------------------------------------------------------
    // GitHub Actions Cache v2 surface (Twirp + Azure BlockBlob + legacy lookup)
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn handle_actions<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        let required_verb = match raw_path {
            "/_apis/artifactcache/cache"
            | "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL" => {
                Verb::Read
            }
            p if p.starts_with("/_terrane/actions-download/") => Verb::Read,
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
            | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
                Verb::Commit
            }
            p if p.starts_with("/_terrane/actions-upload/") => Verb::Commit,
            _ => {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            }
        };

        if let Err(err) = Self::check_auth(
            &self.actions_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
        ) {
            return auth_error_http(err);
        }

        // Legacy GET /_apis/artifactcache/cache?keys=...&version=...
        if raw_path == "/_apis/artifactcache/cache" {
            if *method != Method::GET {
                return status_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "application/json",
                    Vec::new(),
                );
            }
            let params = parse_query_params(raw_query);
            let (Some(keys_raw), Some(version)) = (params.get("keys"), params.get("version"))
            else {
                return status_response(StatusCode::BAD_REQUEST, "application/json", Vec::new());
            };
            let stems: Vec<Vec<u8>> = keys_raw
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
                .collect();
            let Some((first_key, restore_keys)) = stems.split_first() else {
                return status_response(StatusCode::BAD_REQUEST, "application/json", Vec::new());
            };
            let times = &self.actions_entry_times;
            let version_bytes = version.as_bytes();
            let matched = actions::match_key(
                &self.actions_contents,
                &self.actions_tree,
                &|key| {
                    let norm = actions::normalize_key(key);
                    times
                        .get(&(version_bytes.to_vec(), norm))
                        .copied()
                        .unwrap_or(0)
                },
                version_bytes,
                first_key,
                restore_keys,
            );
            return match matched {
                Some(matched_key) => {
                    let dl_id =
                        self.allocate_actions_download(version_bytes.to_vec(), matched_key.clone());
                    let payload = json!({
                        "cacheKey": String::from_utf8_lossy(&matched_key),
                        "version": version,
                        "archiveLocation": format!("/_terrane/actions-download/{dl_id}"),
                    });
                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    status_response(StatusCode::OK, "application/json", bytes)
                }
                None => status_response(StatusCode::NO_CONTENT, "application/json", Vec::new()),
            };
        }

        // Download URL: GET /_terrane/actions-download/<id>
        if let Some(id_str) = raw_path.strip_prefix("/_terrane/actions-download/") {
            if *method != Method::GET && *method != Method::HEAD {
                return status_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "application/octet-stream",
                    Vec::new(),
                );
            }
            let Ok(id) = id_str.parse::<u64>() else {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            };
            let Some((version, norm_key)) = self.actions_downloads.get(&id) else {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            };
            return match actions::project_entry(
                &self.actions_contents,
                &self.actions_tree,
                version,
                norm_key,
            ) {
                Some(bytes) => {
                    let len = bytes.len();
                    let body = if *method == Method::HEAD {
                        Vec::new()
                    } else {
                        bytes
                    };
                    let mut r = status_response(StatusCode::OK, "application/octet-stream", body);
                    set_header(&mut r, header::CONTENT_LENGTH, &len.to_string());
                    r
                }
                None => status_response(StatusCode::NOT_FOUND, "application/json", Vec::new()),
            };
        }

        // Azure BlockBlob upload: PUT /_terrane/actions-upload/<id>?comp=block|blocklist
        if let Some(id_str) = raw_path.strip_prefix("/_terrane/actions-upload/") {
            if *method != Method::PUT {
                return status_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "application/json",
                    Vec::new(),
                );
            }
            let Ok(id) = id_str.parse::<u64>() else {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            };
            let params = parse_query_params(raw_query);
            let Some(session) = self.actions_uploads.get_mut(&id) else {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            };
            match params.get("comp").map(String::as_str) {
                Some("block") => {
                    let Some(block_id_raw) = params.get("blockid") else {
                        return status_response(
                            StatusCode::BAD_REQUEST,
                            "application/json",
                            Vec::new(),
                        );
                    };
                    let block_id = percent_decode(block_id_raw);
                    if !session.staged_order.iter().any(|b| b == &block_id) {
                        session.staged_order.push(block_id.clone());
                    }
                    session.upload.stage_block(block_id, body.to_vec());
                    return status_response(StatusCode::CREATED, "application/xml", Vec::new());
                }
                Some("blocklist") => {
                    let Some(list) = parse_azure_block_list_xml(body) else {
                        return status_response(
                            StatusCode::BAD_REQUEST,
                            "application/xml",
                            Vec::new(),
                        );
                    };
                    session.block_list = Some(list);
                    return status_response(StatusCode::CREATED, "application/xml", Vec::new());
                }
                None => {
                    // Single-shot PUT upload without comp=block.
                    let block_id = b"single".to_vec();
                    session.upload.stage_block(block_id.clone(), body.to_vec());
                    session.block_list = Some(vec![block_id]);
                    return status_response(StatusCode::CREATED, "application/xml", Vec::new());
                }
                _ => {
                    return status_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        Vec::new(),
                    );
                }
            }
        }

        // Twirp Actions Cache v2 RPCs
        if *method != Method::POST {
            return status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/json",
                Vec::new(),
            );
        }
        let is_proto = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/protobuf"));

        match raw_path {
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry" => {
                let (key, version) = if is_proto {
                    let Ok(req) = TwirpCreateCacheEntryRequest::decode(body) else {
                        return twirp_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_argument",
                            "invalid protobuf",
                        );
                    };
                    (req.key, req.version)
                } else {
                    let Ok(req) = serde_json::from_slice::<JsonCreateCacheEntryRequest>(body)
                    else {
                        return twirp_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_argument",
                            "invalid JSON",
                        );
                    };
                    (req.key, req.version)
                };
                match actions::reserve(
                    &self.actions_contents,
                    &self.actions_tree,
                    version.as_bytes(),
                    key.as_bytes(),
                ) {
                    Ok(upload) => {
                        let id = self.next_actions_id;
                        self.next_actions_id = self.next_actions_id.saturating_add(1);
                        self.actions_uploads.insert(
                            id,
                            ActionsUploadSession {
                                upload,
                                block_list: None,
                                staged_order: Vec::new(),
                                created_at: auth.now,
                            },
                        );
                        let signed_upload_url = format!("/_terrane/actions-upload/{id}");
                        if is_proto {
                            let msg = TwirpCreateCacheEntryResponse {
                                ok: true,
                                signed_upload_url,
                            };
                            status_response(
                                StatusCode::OK,
                                "application/protobuf",
                                msg.encode_to_vec(),
                            )
                        } else {
                            let bytes = serde_json::to_vec(&json!({
                                "ok": true,
                                "signed_upload_url": signed_upload_url,
                            }))
                            .unwrap_or_default();
                            status_response(StatusCode::OK, "application/json", bytes)
                        }
                    }
                    Err(actions::ActionsError::AlreadyExists) => {
                        if is_proto {
                            let msg = TwirpCreateCacheEntryResponse {
                                ok: false,
                                signed_upload_url: String::new(),
                            };
                            status_response(
                                StatusCode::OK,
                                "application/protobuf",
                                msg.encode_to_vec(),
                            )
                        } else {
                            let bytes = serde_json::to_vec(&json!({
                                "ok": false,
                                "signed_upload_url": "",
                            }))
                            .unwrap_or_default();
                            status_response(StatusCode::OK, "application/json", bytes)
                        }
                    }
                    Err(err) => twirp_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_argument",
                        &err.to_string(),
                    ),
                }
            }
            "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
                let (key, version, size_bytes) = if is_proto {
                    let Ok(req) = TwirpFinalizeCacheEntryRequest::decode(body) else {
                        return twirp_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_argument",
                            "invalid protobuf",
                        );
                    };
                    (req.key, req.version, usize::try_from(req.size_bytes).ok())
                } else {
                    let Ok(req) = serde_json::from_slice::<JsonFinalizeCacheEntryRequest>(body)
                    else {
                        return twirp_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_argument",
                            "invalid JSON",
                        );
                    };
                    (req.key, req.version, req.size_bytes)
                };
                let norm_key = actions::normalize_key(key.as_bytes());
                let found_id = self
                    .actions_uploads
                    .iter()
                    .find(|(_, s)| {
                        s.upload.version == version.as_bytes()
                            && actions::normalize_key(&s.upload.key) == norm_key
                    })
                    .map(|(&id, _)| id);
                let Some(upload_id) = found_id else {
                    return twirp_error(StatusCode::NOT_FOUND, "not_found", "upload not found");
                };
                let Some(session) = self.actions_uploads.remove(&upload_id) else {
                    return twirp_error(StatusCode::NOT_FOUND, "not_found", "upload not found");
                };
                let block_list = session
                    .block_list
                    .unwrap_or_else(|| session.staged_order.clone());
                let op = match size_bytes {
                    Some(expected) if expected > 0 => {
                        session.upload.commit_blocks_sized(&block_list, expected)
                    }
                    _ => session.upload.commit_blocks(&block_list),
                };
                let Some(commit_op) = op else {
                    return twirp_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_argument",
                        "missing staged blocks or size mismatch",
                    );
                };
                match actions::apply(&mut self.actions_contents, &commit_op, &self.actions_tree) {
                    Ok(next_tree) => {
                        self.actions_tree = next_tree;
                        self.actions_entry_times
                            .insert((version.into_bytes(), norm_key), auth.now);
                        if is_proto {
                            let msg = TwirpFinalizeCacheEntryResponse {
                                ok: true,
                                entry_id: i64::try_from(upload_id).unwrap_or(i64::MAX),
                            };
                            status_response(
                                StatusCode::OK,
                                "application/protobuf",
                                msg.encode_to_vec(),
                            )
                        } else {
                            let bytes = serde_json::to_vec(&json!({
                                "ok": true,
                                "entry_id": upload_id,
                            }))
                            .unwrap_or_default();
                            status_response(StatusCode::OK, "application/json", bytes)
                        }
                    }
                    Err(err) => {
                        let status = if err == actions::ActionsError::AlreadyExists {
                            StatusCode::CONFLICT
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        twirp_error(status, "failed_precondition", &err.to_string())
                    }
                }
            }
            "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL" => {
                let (key, restore_keys, version) = if is_proto {
                    let Ok(req) = TwirpGetDownloadUrlRequest::decode(body) else {
                        return twirp_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_argument",
                            "invalid protobuf",
                        );
                    };
                    (req.key, req.restore_keys, req.version)
                } else {
                    let Ok(req) = serde_json::from_slice::<JsonGetDownloadUrlRequest>(body) else {
                        return twirp_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_argument",
                            "invalid JSON",
                        );
                    };
                    (req.key, req.restore_keys, req.version)
                };
                let restore_bytes: Vec<Vec<u8>> =
                    restore_keys.into_iter().map(String::into_bytes).collect();
                let times = &self.actions_entry_times;
                let version_bytes = version.as_bytes();
                let matched = actions::match_key(
                    &self.actions_contents,
                    &self.actions_tree,
                    &|k| {
                        let norm = actions::normalize_key(k);
                        times
                            .get(&(version_bytes.to_vec(), norm))
                            .copied()
                            .unwrap_or(0)
                    },
                    version_bytes,
                    key.as_bytes(),
                    &restore_bytes,
                );
                match matched {
                    Some(matched_key) => {
                        let dl_id = self
                            .allocate_actions_download(version_bytes.to_vec(), matched_key.clone());
                        let matched_str = String::from_utf8_lossy(&matched_key).into_owned();
                        let signed_download_url = format!("/_terrane/actions-download/{dl_id}");
                        if is_proto {
                            let msg = TwirpGetDownloadUrlResponse {
                                ok: true,
                                signed_download_url,
                                matched_key: matched_str,
                            };
                            status_response(
                                StatusCode::OK,
                                "application/protobuf",
                                msg.encode_to_vec(),
                            )
                        } else {
                            let bytes = serde_json::to_vec(&json!({
                                "ok": true,
                                "signed_download_url": signed_download_url,
                                "matched_key": matched_str,
                            }))
                            .unwrap_or_default();
                            status_response(StatusCode::OK, "application/json", bytes)
                        }
                    }
                    None => {
                        if is_proto {
                            let msg = TwirpGetDownloadUrlResponse {
                                ok: false,
                                signed_download_url: String::new(),
                                matched_key: String::new(),
                            };
                            status_response(
                                StatusCode::OK,
                                "application/protobuf",
                                msg.encode_to_vec(),
                            )
                        } else {
                            let bytes = serde_json::to_vec(&json!({
                                "ok": false,
                                "signed_download_url": "",
                                "matched_key": "",
                            }))
                            .unwrap_or_default();
                            status_response(StatusCode::OK, "application/json", bytes)
                        }
                    }
                }
            }
            _ => twirp_error(
                StatusCode::NOT_FOUND,
                "unimplemented",
                "unknown Twirp method",
            ),
        }
    }

    fn allocate_actions_download(&mut self, version: Vec<u8>, norm_key: Vec<u8>) -> u64 {
        let id = self.next_actions_id;
        self.next_actions_id = self.next_actions_id.saturating_add(1);
        self.actions_downloads.insert(id, (version, norm_key));
        id
    }
}

// -----------------------------------------------------------------------------
// Actions Twirp JSON & Protobuf schemas
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct JsonCreateCacheEntryRequest {
    key: String,
    version: String,
}

#[derive(Deserialize)]
struct JsonFinalizeCacheEntryRequest {
    key: String,
    version: String,
    #[serde(default, alias = "sizeBytes", alias = "size")]
    size_bytes: Option<usize>,
}

#[derive(Deserialize)]
struct JsonGetDownloadUrlRequest {
    key: String,
    #[serde(default, alias = "restoreKeys")]
    restore_keys: Vec<String>,
    version: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct TwirpCreateCacheEntryRequest {
    #[prost(string, tag = "2")]
    key: String,
    #[prost(string, tag = "3")]
    version: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct TwirpCreateCacheEntryResponse {
    #[prost(bool, tag = "1")]
    ok: bool,
    #[prost(string, tag = "2")]
    signed_upload_url: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct TwirpFinalizeCacheEntryRequest {
    #[prost(string, tag = "2")]
    key: String,
    #[prost(int64, tag = "3")]
    size_bytes: i64,
    #[prost(string, tag = "4")]
    version: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct TwirpFinalizeCacheEntryResponse {
    #[prost(bool, tag = "1")]
    ok: bool,
    #[prost(int64, tag = "2")]
    entry_id: i64,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct TwirpGetDownloadUrlRequest {
    #[prost(string, tag = "2")]
    key: String,
    #[prost(string, repeated, tag = "3")]
    restore_keys: Vec<String>,
    #[prost(string, tag = "4")]
    version: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct TwirpGetDownloadUrlResponse {
    #[prost(bool, tag = "1")]
    ok: bool,
    #[prost(string, tag = "2")]
    signed_download_url: String,
    #[prost(string, tag = "3")]
    matched_key: String,
}

// -----------------------------------------------------------------------------
// gRPC framing, ByteStream resource parsing, XML BlockList & HTTP helpers
// -----------------------------------------------------------------------------

/// Encodes one protobuf message in standard 5-byte gRPC length-prefixed framing.
#[must_use]
pub fn encode_grpc_frame<M: prost::Message>(msg: &M) -> Vec<u8> {
    encode_grpc_frame_raw(&msg.encode_to_vec())
}

/// Encodes raw protobuf bytes in standard 5-byte gRPC length-prefixed framing.
#[must_use]
pub fn encode_grpc_frame_raw(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0u8);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes one or more concatenated 5-byte gRPC length-prefixed frames.
///
/// # Errors
///
/// Returns an error description if any frame is truncated or uses unsupported
/// compression.
pub fn decode_grpc_frames(mut body: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    let mut frames = Vec::new();
    while !body.is_empty() {
        if body.len() < 5 {
            return Err("truncated gRPC frame header");
        }
        let compressed = body[0];
        if compressed != 0 {
            return Err("compressed gRPC frames are unsupported");
        }
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        let rest = &body[5..];
        if rest.len() < len {
            return Err("truncated gRPC frame payload");
        }
        frames.push(&rest[..len]);
        body = &rest[len..];
    }
    Ok(frames)
}

fn grpc_ok<M: prost::Message>(msg: &M) -> Response<Body> {
    grpc_ok_raw(&msg.encode_to_vec())
}

fn grpc_ok_raw(payload: &[u8]) -> Response<Body> {
    let framed = encode_grpc_frame_raw(payload);
    let mut resp = status_response(StatusCode::OK, "application/grpc", framed);
    set_header(
        &mut resp,
        HeaderName::from_static("grpc-status"),
        &GRPC_OK.to_string(),
    );
    resp
}

fn grpc_error(code: i32, message: &str) -> Response<Body> {
    let mut resp = status_response(StatusCode::OK, "application/grpc", Vec::new());
    set_header(
        &mut resp,
        HeaderName::from_static("grpc-status"),
        &code.to_string(),
    );
    set_header(&mut resp, HeaderName::from_static("grpc-message"), message);
    resp
}

const fn reapi_err_to_grpc_code(err: reapi::ReapiError) -> i32 {
    match err {
        reapi::ReapiError::DigestMismatch | reapi::ReapiError::InvalidDigest => {
            GRPC_INVALID_ARGUMENT
        }
        reapi::ReapiError::NotFound | reapi::ReapiError::InvalidInstance => GRPC_NOT_FOUND,
        reapi::ReapiError::PermissionDenied => GRPC_PERMISSION_DENIED,
    }
}

fn grpc_from_reapi_err(err: reapi::ReapiError) -> Response<Body> {
    grpc_error(reapi_err_to_grpc_code(err), &err.to_string())
}

/// Parses `[<instance>/][compressed-blobs/zstd|blobs]/[<alg>/]<hash>/<size>`.
fn parse_bytestream_read_resource(resource: &str) -> Option<(String, DigestAlg, BlobDigest, bool)> {
    let parts: Vec<&str> = resource.split('/').collect();
    if let Some(pos) = parts.iter().position(|&p| p == "blobs") {
        let instance = parts[..pos].join("/");
        let tail = &parts[pos + 1..];
        let (alg, hash, size_s) = match tail {
            [h, s] => (DigestAlg::Sha256, *h, *s),
            ["sha256", h, s] => (DigestAlg::Sha256, *h, *s),
            ["blake3", h, s] => (DigestAlg::Blake3, *h, *s),
            _ => return None,
        };
        let size = size_s.parse::<u64>().ok()?;
        return Some((
            instance,
            alg,
            BlobDigest {
                alg,
                hash: hash.as_bytes().to_vec(),
                size,
            },
            false,
        ));
    }
    if let Some(pos) = parts.iter().position(|&p| p == "compressed-blobs") {
        let instance = parts[..pos].join("/");
        let tail = &parts[pos + 1..];
        let (alg, hash, size_s) = match tail {
            ["zstd", h, s] => (DigestAlg::Sha256, *h, *s),
            ["zstd", "sha256", h, s] => (DigestAlg::Sha256, *h, *s),
            ["zstd", "blake3", h, s] => (DigestAlg::Blake3, *h, *s),
            _ => return None,
        };
        let size = size_s.parse::<u64>().ok()?;
        return Some((
            instance,
            alg,
            BlobDigest {
                alg,
                hash: hash.as_bytes().to_vec(),
                size,
            },
            true,
        ));
    }
    None
}

/// Parses `[<instance>/]uploads/<uuid>/(blobs|compressed-blobs/zstd)/[<alg>/]<hash>/<size>`.
fn parse_bytestream_write_resource(resource: &str) -> Option<(String, BlobDigest, bool)> {
    let parts: Vec<&str> = resource.split('/').collect();
    let up_pos = parts.iter().position(|&p| p == "uploads")?;
    let instance = parts[..up_pos].join("/");
    let after_uuid = parts.get(up_pos + 2..)?;
    match after_uuid {
        ["blobs", h, s] | ["blobs", "sha256", h, s] => {
            let size = s.parse::<u64>().ok()?;
            Some((
                instance,
                BlobDigest {
                    alg: DigestAlg::Sha256,
                    hash: h.as_bytes().to_vec(),
                    size,
                },
                false,
            ))
        }
        ["blobs", "blake3", h, s] => {
            let size = s.parse::<u64>().ok()?;
            Some((
                instance,
                BlobDigest {
                    alg: DigestAlg::Blake3,
                    hash: h.as_bytes().to_vec(),
                    size,
                },
                false,
            ))
        }
        ["compressed-blobs", "zstd", h, s] | ["compressed-blobs", "zstd", "sha256", h, s] => {
            let size = s.parse::<u64>().ok()?;
            Some((
                instance,
                BlobDigest {
                    alg: DigestAlg::Sha256,
                    hash: h.as_bytes().to_vec(),
                    size,
                },
                true,
            ))
        }
        ["compressed-blobs", "zstd", "blake3", h, s] => {
            let size = s.parse::<u64>().ok()?;
            Some((
                instance,
                BlobDigest {
                    alg: DigestAlg::Blake3,
                    hash: h.as_bytes().to_vec(),
                    size,
                },
                true,
            ))
        }
        _ => None,
    }
}

/// Parses Azure BlockBlob XML `<BlockList><Latest>id</Latest>...</BlockList>`.
fn parse_azure_block_list_xml(xml: &[u8]) -> Option<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(xml).ok()?;
    let mut ids = Vec::new();
    let mut rest = text;
    while let Some(open_idx) = rest.find('<') {
        rest = &rest[open_idx + 1..];
        let close_tag_end = rest.find('>')?;
        let tag_name = rest[..close_tag_end].trim();
        rest = &rest[close_tag_end + 1..];
        if matches!(tag_name, "Latest" | "Uncommitted" | "Committed") {
            let closing = format!("</{tag_name}>");
            let end_idx = rest.find(&closing)?;
            let inner = rest[..end_idx].trim();
            if !inner.is_empty() {
                // Keep exact block ID string bytes (matching URL query `blockid=...`).
                // Also accept base64-encoded block IDs verbatim since Actions runners send
                // identical base64 strings in `?blockid=` and `<Latest>...</Latest>`.
                ids.push(inner.as_bytes().to_vec());
            }
            rest = &rest[end_idx + closing.len()..];
        }
    }
    if ids.is_empty() { None } else { Some(ids) }
}

fn percent_decode(input: &str) -> Vec<u8> {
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

fn parse_query_params(raw_query: &str) -> BTreeMap<String, String> {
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

fn format_upload_range(len: usize) -> String {
    if len == 0 {
        "0-0".to_owned()
    } else {
        format!("0-{}", len - 1)
    }
}

fn add_oci_api_version(resp: &mut Response<Body>) {
    resp.headers_mut().insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
}

fn set_header(resp: &mut Response<Body>, name: HeaderName, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        resp.headers_mut().insert(name, val);
    }
}

fn oci_error_response(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(&json!({
        "errors": [{
            "code": code,
            "message": message,
        }]
    }))
    .unwrap_or_default();
    let mut resp = status_response(status, "application/json", bytes);
    add_oci_api_version(&mut resp);
    resp
}

fn oci_error_from_domain(err: OciError) -> Response<Body> {
    let (status, code) = match err {
        OciError::DigestInvalid => (StatusCode::BAD_REQUEST, "DIGEST_INVALID"),
        OciError::NameInvalid => (StatusCode::BAD_REQUEST, "NAME_INVALID"),
        OciError::TagInvalid => (StatusCode::BAD_REQUEST, "TAG_INVALID"),
        OciError::ManifestBlobUnknown => (StatusCode::BAD_REQUEST, "MANIFEST_BLOB_UNKNOWN"),
        OciError::ManifestUnknown => (StatusCode::NOT_FOUND, "MANIFEST_UNKNOWN"),
        OciError::BlobUnknown => (StatusCode::NOT_FOUND, "BLOB_UNKNOWN"),
        OciError::Denied => (StatusCode::FORBIDDEN, "DENIED"),
    };
    oci_error_response(status, code, &err.to_string())
}

fn twirp_error(status: StatusCode, code: &str, msg: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(&json!({
        "code": code,
        "msg": msg,
    }))
    .unwrap_or_default();
    status_response(status, "application/json", bytes)
}

fn auth_error_http(err: AuthCheckError) -> Response<Body> {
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

fn status_response(status: StatusCode, content_type: &str, body: Vec<u8>) -> Response<Body> {
    let mut builder = Response::builder().status(status);
    if let Ok(val) = HeaderValue::from_str(content_type) {
        builder = builder.header(header::CONTENT_TYPE, val);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

// Keep unused imports check clean if base64/reapi_proto items are referenced in tests.
#[allow(dead_code)]
fn _decode_b64_std(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}
#[allow(dead_code)]
const fn _reapi_proto_touch(_: &ActionResult, _: i32) {
    let _ = reapi_proto::GRPC_OK;
}
