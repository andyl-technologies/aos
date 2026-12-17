//! REAPI v2 JSON capabilities and gRPC/protobuf surface adapter for `terraned`.
//!
//! Handles `Capabilities/GetCapabilities`, `ContentAddressableStorage`
//! (`FindMissingBlobs`, `BatchReadBlobs`, `BatchUpdateBlobs`), `ActionCache`
//! (`GetActionResult`, `UpdateActionResult`), and `google.bytestream.ByteStream`
//! (`Read`, `Write`, `QueryWriteStatus`) over standard 5-byte gRPC framing.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::Read as _;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use prost::Message as _;
use serde_json::json;
use terrane_authz::Verb;
use terrane_core::ident::blake3_hash;
use terrane_format::domain::Domain;
use terrane_surfaces::reapi::{
    self, ActionOutputs, BlobDigest, Capabilities, CatalogState as ReapiCatalogState, Compressor,
    DEFAULT_MAX_TREE_DEPTH, DigestAlg, extract_action_result_outputs,
};
use terrane_surfaces::reapi_proto::{
    ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
    BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry,
    COMPRESSOR_IDENTITY, COMPRESSOR_ZSTD, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GRPC_FAILED_PRECONDITION, GRPC_INTERNAL, GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND, GRPC_OK,
    GRPC_PERMISSION_DENIED, GRPC_UNAUTHENTICATED, GRPC_UNIMPLEMENTED, GetActionResultRequest,
    GetCapabilitiesRequest, ProtoDigest, ProtoStatus, QueryWriteStatusRequest,
    QueryWriteStatusResponse, ReadRequest, ReadResponse, ServerCapabilities, Tree,
    UpdateActionResultRequest, WriteRequest, WriteResponse, digest_alg_from_proto,
};

use super::auth::{
    AuthCheckError, SurfaceAuthContext, auth_error_http_for_policy, check_auth, set_header,
    status_response,
};
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, ReapiUploadSession, SurfaceExposurePolicy, SurfaceId,
    SurfaceRegistry, SurfaceWriter,
};

/// Maximum aggregate batch size advertised in REAPI `CacheCapabilities` (64 MiB).
const REAPI_MAX_BATCH_BYTES: i64 = 64 * 1024 * 1024;

/// Maximum number of blob entries accepted in a single `BatchUpdateBlobs` RPC.
const MAX_BATCH_UPDATE_ENTRIES: usize = 4096;

/// Maximum cumulative response bytes allowed across all entries in a single
/// `BatchReadBlobs` request (64 MiB), including duplicate digests.
const MAX_BATCH_READ_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum payload chunk size per `google.bytestream.ReadResponse` message
/// (2 MiB, staying comfortably below standard 4 MiB gRPC `max_recv_message_size`).
const BYTESTREAM_READ_CHUNK_SIZE: usize = 2 * 1024 * 1024;

/// Standard gRPC `RESOURCE_EXHAUSTED` status code.
const GRPC_RESOURCE_EXHAUSTED: i32 = 8;

/// Mutable outputs captured while dispatching one REAPI v2 gRPC request so
/// [`SurfaceRegistry::try_handle_detailed_with_reapi_loader`] can compute
/// exact per-domain WAL deltas and roll back cleanly on persistence failure.
pub(super) struct ReapiDispatchOut {
    pub(super) writer: Option<SurfaceWriter>,
    pub(super) restored_upload: Option<(String, ReapiUploadSession)>,
    pub(super) resolved_domain: Domain,
    pub(super) prev_state: Option<ReapiCatalogState>,
    pub(super) domain_key: Option<String>,
    pub(super) domain_existed: bool,
}

impl ReapiDispatchOut {
    pub(super) const fn new(default_domain: Domain) -> Self {
        Self {
            writer: None,
            restored_upload: None,
            resolved_domain: default_domain,
            prev_state: None,
            domain_key: None,
            domain_existed: false,
        }
    }
}

/// Resolved REAPI v2 instance target mapping an `instance_name` to its backing
/// domain-state key and authorizing disclosure [`Domain`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedReapiInstance {
    /// Key into [`SurfaceRegistry::reapi_domain_states`], or `None` for the
    /// default [`SurfaceRegistry::reapi_state`].
    domain_key: Option<String>,
    /// Disclosure domain against which authorization and private
    /// `Cache-Control` headers are enforced.
    target_domain: Domain,
}

/// Decoded REAPI v2 or Google ByteStream request ready for domain-scoped
/// authorization and execution.
enum ParsedReapiCall {
    GetCapabilities(GetCapabilitiesRequest),
    FindMissingBlobs(FindMissingBlobsRequest),
    BatchReadBlobs(BatchReadBlobsRequest),
    BatchUpdateBlobs(BatchUpdateBlobsRequest),
    GetActionResult(GetActionResultRequest),
    UpdateActionResult {
        req: Box<UpdateActionResultRequest>,
        raw_action_result: Option<Vec<u8>>,
    },
    ByteStreamRead {
        req: ReadRequest,
        digest: BlobDigest,
        zstd_compressed: bool,
    },
    ByteStreamWrite {
        decoded_reqs: Vec<WriteRequest>,
        resource_name: String,
        digest: BlobDigest,
        zstd_compressed: bool,
    },
    ByteStreamQueryWriteStatus {
        req: QueryWriteStatusRequest,
        digest: BlobDigest,
    },
}

/// Parse or instance-resolution failure encountered before RPC execution.
///
/// Carries `resolved_domain` whenever the target domain was already known
/// before parsing failed (for example when ByteStream frame 0 names a private
/// instance and frame 1 is corrupt), so authorization and private
/// `Cache-Control` enforcement still run against that domain.
struct ReapiParseFailure {
    resolved_domain: Option<Domain>,
    code: i32,
    message: &'static str,
}

impl SurfaceRegistry {
    /// Serves the JSON capabilities discovery endpoint `/reapi/v2/capabilities`.
    pub(super) fn handle_reapi_capabilities_json(
        &self,
        method: &Method,
        raw_target: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
    ) -> Response<Body> {
        let mut unused_writer = None;
        if let Err(err) = check_auth(
            SurfaceId::Reapi,
            &self.reapi_policy,
            Verb::Read,
            method,
            raw_target,
            headers,
            body,
            auth,
            &mut unused_writer,
        ) {
            return auth_error_http_for_policy(err, &self.reapi_policy);
        }
        if *method != Method::GET {
            return status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/json",
                Vec::new(),
            );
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

    /// Inspects a REAPI v2 or Google ByteStream gRPC POST request body without
    /// mutating state and returns its resolved `(domain_key, target_domain)`,
    /// if parseable.
    ///
    /// Used by the HTTP layer to compute domain-specific recall sets and ensure
    /// any evicted packs for that domain are cached before acquiring a write
    /// lock on gateway state.
    #[must_use]
    pub(crate) fn peek_reapi_target_domain(
        &self,
        raw_path: &str,
        body: &[u8],
    ) -> Option<(Option<String>, Domain)> {
        match self.parse_reapi_call(raw_path, body) {
            Ok((_, resolved)) => Some((resolved.domain_key, resolved.target_domain)),
            Err(failure) => failure.resolved_domain.map(|domain| {
                let domain_key = if domain == self.reapi_policy.domain {
                    None
                } else {
                    domain.render().ok()
                };
                (domain_key, domain)
            }),
        }
    }

    /// Handles one REAPI v2 or Google ByteStream gRPC POST request.
    ///
    /// Parses and resolves the target REAPI instance (`""`, `"public"`, or
    /// `"private/<name>"`) BEFORE checking authorization so every RPC is
    /// authorized against its resolved target [`Domain`] and private
    /// `Cache-Control` headers are applied whenever that target is private.
    ///
    /// After authorization succeeds, invokes `reapi_loader` lazily when the
    /// resolved non-default domain is not yet cached in
    /// [`Self::reapi_domain_states`], then snapshots pre-mutation state for
    /// mutating verbs.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_reapi_grpc(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
        reapi_loader: &mut dyn FnMut(&Domain, &str) -> Option<ReapiCatalogState>,
        out: &mut ReapiDispatchOut,
    ) -> Response<Body> {
        self.prune_expired(auth.now);

        let required_verb = match raw_path {
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
            | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
            | "/google.bytestream.ByteStream/Write" => Verb::Commit,
            _ => Verb::Read,
        };

        if *method != Method::POST {
            let policy = self.effective_reapi_policy(&self.reapi_policy.domain);
            out.resolved_domain = policy.domain.clone();
            if let Some(resp) = self.authorize_reapi_call(
                &policy,
                required_verb,
                method,
                raw_target,
                headers,
                body,
                auth,
                &mut out.writer,
            ) {
                return resp;
            }
            return status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/grpc",
                Vec::new(),
            );
        }

        let (parsed_call, resolved) = match self.parse_reapi_call(raw_path, body) {
            Ok(parsed) => parsed,
            Err(failure) => {
                let target_domain = failure
                    .resolved_domain
                    .unwrap_or_else(|| self.reapi_policy.domain.clone());
                out.resolved_domain = target_domain.clone();
                let policy = self.effective_reapi_policy(&target_domain);
                if let Some(resp) = self.authorize_reapi_call(
                    &policy,
                    required_verb,
                    method,
                    raw_target,
                    headers,
                    body,
                    auth,
                    &mut out.writer,
                ) {
                    return resp;
                }
                return grpc_error(failure.code, failure.message);
            }
        };

        out.resolved_domain = resolved.target_domain.clone();
        let effective_policy = self.effective_reapi_policy(&resolved.target_domain);
        if let Some(resp) = self.authorize_reapi_call(
            &effective_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
            &mut out.writer,
        ) {
            return resp;
        }

        // Lazily hydrate non-default REAPI domains only after authorization
        // succeeds, and only insert when the backing store actually holds
        // persisted REAPI state for that domain (preserving H8 DoS protection).
        if let Some(ref key) = resolved.domain_key
            && !self.reapi_domain_states.contains_key(key)
            && let Some(hydrated) = reapi_loader(&resolved.target_domain, key)
        {
            self.reapi_domain_states.insert(key.clone(), hydrated);
        }

        if required_verb == Verb::Commit {
            out.domain_key = resolved.domain_key.clone();
            match resolved.domain_key.as_deref() {
                None => {
                    out.domain_existed = true;
                    out.prev_state = Some(self.reapi_state.clone());
                }
                Some(key) => {
                    if let Some(existing) = self.reapi_domain_states.get(key) {
                        out.domain_existed = true;
                        out.prev_state = Some(existing.clone());
                    } else {
                        out.domain_existed = false;
                        out.prev_state = Some(ReapiCatalogState::default());
                    }
                }
            }
        }

        match parsed_call {
            ParsedReapiCall::GetCapabilities(req) => self.handle_get_capabilities(req),
            ParsedReapiCall::FindMissingBlobs(req) => {
                self.handle_find_missing_blobs(req, &resolved)
            }
            ParsedReapiCall::BatchReadBlobs(req) => self.handle_batch_read_blobs(req, &resolved),
            ParsedReapiCall::BatchUpdateBlobs(req) => {
                self.handle_batch_update_blobs(req, &resolved)
            }
            ParsedReapiCall::GetActionResult(req) => self.handle_get_action_result(req, &resolved),
            ParsedReapiCall::UpdateActionResult {
                req,
                raw_action_result,
            } => self.handle_update_action_result(*req, raw_action_result, &resolved),
            ParsedReapiCall::ByteStreamRead {
                req,
                digest,
                zstd_compressed,
            } => self.handle_bytestream_read(req, digest, zstd_compressed, &resolved),
            ParsedReapiCall::ByteStreamWrite {
                decoded_reqs,
                resource_name,
                digest,
                zstd_compressed,
            } => self.handle_bytestream_write(
                decoded_reqs,
                resource_name,
                digest,
                zstd_compressed,
                &resolved,
                auth.now,
                &mut out.restored_upload,
            ),
            ParsedReapiCall::ByteStreamQueryWriteStatus { req, digest } => {
                self.handle_bytestream_query_write_status(req, digest, &resolved)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_reapi_call(
        &self,
        policy: &SurfaceExposurePolicy,
        required_verb: Verb,
        method: &Method,
        raw_target: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
        writer_out: &mut Option<SurfaceWriter>,
    ) -> Option<Response<Body>> {
        if let Err(err) = check_auth(
            SurfaceId::Reapi,
            policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
            writer_out,
        ) {
            if policy.hide_existence {
                return Some(grpc_error(GRPC_NOT_FOUND, "not found"));
            }
            let (code, msg) = match err {
                AuthCheckError::Unauthenticated => (GRPC_UNAUTHENTICATED, "unauthenticated"),
                AuthCheckError::Forbidden => (GRPC_PERMISSION_DENIED, "permission denied"),
            };
            return Some(grpc_error(code, msg));
        }
        None
    }

    pub(crate) fn effective_reapi_policy(&self, target_domain: &Domain) -> SurfaceExposurePolicy {
        let mut policy = self.reapi_policy.clone();
        policy.domain = target_domain.clone();
        // Unauthenticated public_read MUST ONLY apply to Domain::Public, never
        // to Domain::Private(_), regardless of the exposure's default domain.
        policy.public_read = self.reapi_policy.public_read && *target_domain == Domain::Public;
        // Private domains always collapse auth/authz errors to NOT_FOUND so
        // callers cannot probe tenant existence.
        policy.hide_existence =
            self.reapi_policy.hide_existence || matches!(target_domain, Domain::Private(_));
        policy
    }

    fn parse_reapi_call(
        &self,
        raw_path: &str,
        body: &[u8],
    ) -> Result<(ParsedReapiCall, ResolvedReapiInstance), ReapiParseFailure> {
        let fail =
            |resolved_domain: Option<Domain>, code: i32, message: &'static str| ReapiParseFailure {
                resolved_domain,
                code,
                message,
            };

        if !matches!(
            raw_path,
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities"
                | "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs"
                | "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs"
                | "/build.bazel.remote.execution.v2.ActionCache/GetActionResult"
                | "/google.bytestream.ByteStream/Read"
                | "/google.bytestream.ByteStream/QueryWriteStatus"
                | "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
                | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
                | "/google.bytestream.ByteStream/Write"
        ) {
            return Err(fail(None, GRPC_UNIMPLEMENTED, "unknown REAPI method"));
        }

        let frames = match decode_grpc_frames(body) {
            Ok(frames) if !frames.is_empty() => frames,
            _ => {
                return Err(fail(
                    None,
                    GRPC_INVALID_ARGUMENT,
                    "malformed gRPC length-prefixed frame",
                ));
            }
        };

        match raw_path {
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities" => {
                let req = GetCapabilitiesRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid GetCapabilitiesRequest",
                    )
                })?;
                let resolved = self
                    .resolve_reapi_instance(&req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((ParsedReapiCall::GetCapabilities(req), resolved))
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs" => {
                let req = FindMissingBlobsRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid FindMissingBlobsRequest",
                    )
                })?;
                let resolved = self
                    .resolve_reapi_instance(&req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((ParsedReapiCall::FindMissingBlobs(req), resolved))
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs" => {
                let req = BatchReadBlobsRequest::decode(frames[0]).map_err(|_| {
                    fail(None, GRPC_INVALID_ARGUMENT, "invalid BatchReadBlobsRequest")
                })?;
                let resolved = self
                    .resolve_reapi_instance(&req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((ParsedReapiCall::BatchReadBlobs(req), resolved))
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs" => {
                let req = BatchUpdateBlobsRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid BatchUpdateBlobsRequest",
                    )
                })?;
                let resolved = self
                    .resolve_reapi_instance(&req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((ParsedReapiCall::BatchUpdateBlobs(req), resolved))
            }
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult" => {
                let req = GetActionResultRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid GetActionResultRequest",
                    )
                })?;
                let resolved = self
                    .resolve_reapi_instance(&req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((ParsedReapiCall::GetActionResult(req), resolved))
            }
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult" => {
                let req = UpdateActionResultRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid UpdateActionResultRequest",
                    )
                })?;
                let raw_action_result = extract_proto_length_delimited_field(frames[0], 3);
                let resolved = self
                    .resolve_reapi_instance(&req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((
                    ParsedReapiCall::UpdateActionResult {
                        req: Box::new(req),
                        raw_action_result,
                    },
                    resolved,
                ))
            }
            "/google.bytestream.ByteStream/Read" => {
                let req = ReadRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid ByteStream ReadRequest",
                    )
                })?;
                let (instance, _alg, digest, zstd_compressed) =
                    parse_bytestream_read_resource(&req.resource_name).ok_or_else(|| {
                        fail(
                            None,
                            GRPC_INVALID_ARGUMENT,
                            "invalid ByteStream resource_name",
                        )
                    })?;
                let resolved = self
                    .resolve_reapi_instance(&instance)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((
                    ParsedReapiCall::ByteStreamRead {
                        req,
                        digest,
                        zstd_compressed,
                    },
                    resolved,
                ))
            }
            "/google.bytestream.ByteStream/Write" => self.parse_bytestream_write_frames(&frames),
            "/google.bytestream.ByteStream/QueryWriteStatus" => {
                let req = QueryWriteStatusRequest::decode(frames[0]).map_err(|_| {
                    fail(
                        None,
                        GRPC_INVALID_ARGUMENT,
                        "invalid QueryWriteStatusRequest",
                    )
                })?;
                let (instance, digest, _zstd) = parse_bytestream_write_resource(&req.resource_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "upload not found"))?;
                let resolved = self
                    .resolve_reapi_instance(&instance)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
                Ok((
                    ParsedReapiCall::ByteStreamQueryWriteStatus { req, digest },
                    resolved,
                ))
            }
            _ => Err(fail(None, GRPC_UNIMPLEMENTED, "unknown REAPI method")),
        }
    }

    fn parse_bytestream_write_frames(
        &self,
        frames: &[&[u8]],
    ) -> Result<(ParsedReapiCall, ResolvedReapiInstance), ReapiParseFailure> {
        let fail =
            |resolved_domain: Option<Domain>, code: i32, message: &'static str| ReapiParseFailure {
                resolved_domain,
                code,
                message,
            };

        let mut decoded_reqs = Vec::with_capacity(frames.len());
        let mut first_resolved_domain: Option<Domain> = None;
        for frame in frames {
            let Ok(req) = WriteRequest::decode(*frame) else {
                return Err(fail(
                    first_resolved_domain,
                    GRPC_INVALID_ARGUMENT,
                    "invalid ByteStream WriteRequest",
                ));
            };
            if first_resolved_domain.is_none()
                && !req.resource_name.is_empty()
                && let Some((instance, _, _)) = parse_bytestream_write_resource(&req.resource_name)
                && let Some(resolved) = self.resolve_reapi_instance(&instance)
            {
                first_resolved_domain = Some(resolved.target_domain);
            }
            decoded_reqs.push(req);
        }

        let mut resource_name = String::new();
        for req in &decoded_reqs {
            if !req.resource_name.is_empty() {
                if resource_name.is_empty() {
                    resource_name.clone_from(&req.resource_name);
                } else if resource_name != req.resource_name {
                    return Err(fail(
                        first_resolved_domain,
                        GRPC_INVALID_ARGUMENT,
                        "mismatched resource_name across ByteStream frames",
                    ));
                }
            }
            if resource_name.is_empty() {
                return Err(fail(
                    first_resolved_domain,
                    GRPC_INVALID_ARGUMENT,
                    "missing resource_name",
                ));
            }
        }

        let (instance, digest, zstd_compressed) =
            parse_bytestream_write_resource(&resource_name)
                .ok_or_else(|| fail(None, GRPC_INVALID_ARGUMENT, "invalid write resource_name"))?;
        let resolved = self
            .resolve_reapi_instance(&instance)
            .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
        Ok((
            ParsedReapiCall::ByteStreamWrite {
                decoded_reqs,
                resource_name,
                digest,
                zstd_compressed,
            },
            resolved,
        ))
    }

    fn resolve_reapi_instance(&self, instance_name: &str) -> Option<ResolvedReapiInstance> {
        if instance_name.as_bytes() == self.reapi_config.instance_name.as_slice() {
            return Some(ResolvedReapiInstance {
                domain_key: None,
                target_domain: self.reapi_policy.domain.clone(),
            });
        }
        if instance_name == "public" {
            let domain_key = if self.reapi_policy.domain == Domain::Public {
                None
            } else {
                Some("public".to_owned())
            };
            return Some(ResolvedReapiInstance {
                domain_key,
                target_domain: Domain::Public,
            });
        }
        if let Some(priv_name) = instance_name.strip_prefix("private/")
            && let Ok(domain) = Domain::private_from_str(priv_name)
        {
            let domain_key = if self.reapi_policy.domain == domain {
                None
            } else {
                Some(instance_name.to_owned())
            };
            return Some(ResolvedReapiInstance {
                domain_key,
                target_domain: domain,
            });
        }
        None
    }

    fn reapi_state_ref(&self, domain_key: Option<&str>) -> Option<&ReapiCatalogState> {
        match domain_key {
            None => Some(&self.reapi_state),
            Some(dom) => self.reapi_domain_states.get(dom),
        }
    }

    fn reapi_state_mut(&mut self, domain_key: Option<&str>) -> &mut ReapiCatalogState {
        match domain_key {
            None => &mut self.reapi_state,
            Some(dom) => self.reapi_domain_states.entry(dom.to_string()).or_default(),
        }
    }

    fn handle_get_capabilities(&self, req: GetCapabilitiesRequest) -> Response<Body> {
        let mut cfg = self.reapi_config.clone();
        cfg.instance_name = req.instance_name.into_bytes();
        let caps = reapi::capabilities(&cfg);
        let msg = ServerCapabilities::from_domain(&caps, REAPI_MAX_BATCH_BYTES);
        grpc_ok(&msg)
    }

    fn handle_find_missing_blobs(
        &self,
        req: FindMissingBlobsRequest,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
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
        // Read-only lookup: never insert empty entries into `reapi_domain_states`
        // for uninitialized domains.
        let missing = match self.reapi_state_ref(resolved.domain_key.as_deref()) {
            Some(state) => reapi::find_missing(&state.to_store(), &digests),
            None => digests
                .into_iter()
                .filter(|d| *d != reapi::empty_digest(d.alg))
                .collect(),
        };
        let msg = FindMissingBlobsResponse {
            missing_blob_digests: missing.iter().map(ProtoDigest::from_blob).collect(),
        };
        grpc_ok(&msg)
    }

    fn handle_batch_read_blobs(
        &self,
        req: BatchReadBlobsRequest,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };

        // Enforce a strict cumulative response byte cap across all requested
        // digests (including duplicates) BEFORE reading or allocating payloads.
        let mut declared_total: u64 = 0;
        for proto_d in &req.digests {
            if let Ok(size) = u64::try_from(proto_d.size_bytes) {
                let Some(next_total) = declared_total.checked_add(size) else {
                    return grpc_error(
                        GRPC_RESOURCE_EXHAUSTED,
                        "BatchReadBlobs cumulative response size exceeds limit",
                    );
                };
                if next_total > MAX_BATCH_READ_RESPONSE_BYTES {
                    return grpc_error(
                        GRPC_RESOURCE_EXHAUSTED,
                        "BatchReadBlobs cumulative response size exceeds limit",
                    );
                }
                declared_total = next_total;
            }
        }

        let prefer_zstd = req.acceptable_compressors.contains(&COMPRESSOR_ZSTD);
        let store = self
            .reapi_state_ref(resolved.domain_key.as_deref())
            .map(ReapiCatalogState::to_store)
            .unwrap_or_default();
        let mut responses = Vec::with_capacity(req.digests.len());
        let mut actual_total: u64 = 0;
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
            match reapi::read_blob(&store, &blob) {
                Some(raw) => {
                    let raw_len = raw.len() as u64;
                    let (data, compressor) = if prefer_zstd {
                        match zstd::stream::encode_all(raw.as_slice(), 3) {
                            Ok(comp) => (comp, COMPRESSOR_ZSTD),
                            Err(_) => (raw, COMPRESSOR_IDENTITY),
                        }
                    } else {
                        (raw, COMPRESSOR_IDENTITY)
                    };
                    let entry_bytes = raw_len.max(data.len() as u64);
                    let Some(next_total) = actual_total.checked_add(entry_bytes) else {
                        return grpc_error(
                            GRPC_RESOURCE_EXHAUSTED,
                            "BatchReadBlobs cumulative response size exceeds limit",
                        );
                    };
                    if next_total > MAX_BATCH_READ_RESPONSE_BYTES {
                        return grpc_error(
                            GRPC_RESOURCE_EXHAUSTED,
                            "BatchReadBlobs cumulative response size exceeds limit",
                        );
                    }
                    actual_total = next_total;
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

    fn handle_batch_update_blobs(
        &mut self,
        req: BatchUpdateBlobsRequest,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        if req.requests.len() > MAX_BATCH_UPDATE_ENTRIES {
            return grpc_error(
                GRPC_RESOURCE_EXHAUSTED,
                "BatchUpdateBlobs entry count exceeds limit",
            );
        }
        let max_pack = self.max_pack;
        let batch_budget = usize::try_from(REAPI_MAX_BATCH_BYTES)
            .unwrap_or(usize::MAX)
            .min(max_pack);
        let batch_budget_u64 = batch_budget as u64;

        // Enforce cumulative declared byte cap BEFORE reading or decompressing
        // any blob in the batch.
        let mut declared_total: u64 = 0;
        for entry in &req.requests {
            if let Some(d) = &entry.digest
                && let Ok(size) = u64::try_from(d.size_bytes)
            {
                let Some(next_total) = declared_total.checked_add(size) else {
                    return grpc_error(
                        GRPC_RESOURCE_EXHAUSTED,
                        "BatchUpdateBlobs cumulative size exceeds limit",
                    );
                };
                if next_total > batch_budget_u64 {
                    return grpc_error(
                        GRPC_RESOURCE_EXHAUSTED,
                        "BatchUpdateBlobs cumulative size exceeds limit",
                    );
                }
                declared_total = next_total;
            }
        }

        let mut cumulative_bytes: usize = 0;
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
            let remaining_budget = batch_budget.saturating_sub(cumulative_bytes);
            let remaining_budget_u64 = remaining_budget as u64;
            if blob_digest.size > remaining_budget_u64 {
                return grpc_error(
                    GRPC_RESOURCE_EXHAUSTED,
                    "BatchUpdateBlobs cumulative decompressed size exceeds limit",
                );
            }
            let raw = match entry.compressor {
                COMPRESSOR_IDENTITY => {
                    if entry.data.len() > remaining_budget {
                        return grpc_error(
                            GRPC_RESOURCE_EXHAUSTED,
                            "BatchUpdateBlobs cumulative size exceeds limit",
                        );
                    }
                    entry.data
                }
                COMPRESSOR_ZSTD => {
                    let Ok(decoder) = zstd::stream::read::Decoder::new(entry.data.as_slice())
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
                    let capped_size = blob_digest.size.min(remaining_budget_u64);
                    let limit = capped_size.saturating_add(1);
                    let mut out = Vec::new();
                    if decoder.take(limit).read_to_end(&mut out).is_err()
                        || out.len() as u64 != blob_digest.size
                        || out.len() > remaining_budget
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
            cumulative_bytes = cumulative_bytes.saturating_add(raw.len());
            let write_result = {
                let empty_state;
                let state = match self.reapi_state_ref(resolved.domain_key.as_deref()) {
                    Some(st) => st,
                    None => {
                        empty_state = ReapiCatalogState::default();
                        &empty_state
                    }
                };
                reapi::write_blob(state, &blob_digest, &raw)
            };
            match write_result {
                Ok(next_state) => {
                    *self.reapi_state_mut(resolved.domain_key.as_deref()) = next_state;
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

    fn handle_get_action_result(
        &self,
        req: GetActionResultRequest,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
        };
        let Some(state) = self.reapi_state_ref(resolved.domain_key.as_deref()) else {
            return grpc_error(GRPC_NOT_FOUND, "action result not found");
        };
        let store = state.to_store();
        let raw = state.get_action_result_exact(
            &|raw_ar| {
                let seen_dirs = RefCell::new(BTreeSet::new());
                reapi::transitive_outputs_checked(
                    &store,
                    &|raw| extract_action_outputs_for_transitive_check(alg, raw, &store),
                    &|raw_dir| parse_directory_dedup(alg, raw_dir, &seen_dirs),
                    DEFAULT_MAX_TREE_DEPTH,
                    raw_ar,
                )
            },
            &action,
        );
        match raw {
            Some(bytes) => grpc_ok_raw(&bytes),
            None => grpc_error(GRPC_NOT_FOUND, "action result not found"),
        }
    }

    fn handle_update_action_result(
        &mut self,
        req: UpdateActionResultRequest,
        raw_action_result: Option<Vec<u8>>,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
        };
        if !self.reapi_config.action_cache_update_enabled {
            return grpc_error(GRPC_PERMISSION_DENIED, "action cache updates are disabled");
        }
        let action_result = req.action_result.unwrap_or_default();

        // Validate that every output file, stdout/stderr, and output directory
        // or tree digest referenced by the ActionResult exists in the resolved
        // domain's CAS before committing so callers cannot poison the
        // ActionCache with dangling digests (and never allocate an entry in
        // `reapi_domain_states` on failure).
        let store = self
            .reapi_state_ref(resolved.domain_key.as_deref())
            .map(ReapiCatalogState::to_store)
            .unwrap_or_default();
        let Some(needed) = extract_action_result_outputs(alg, &action_result, &store) else {
            return grpc_error(
                GRPC_INVALID_ARGUMENT,
                "invalid or corrupt action result output digests",
            );
        };
        let missing = reapi::find_missing(&store, &needed);
        if !missing.is_empty() {
            return grpc_error(
                GRPC_FAILED_PRECONDITION,
                &format!(
                    "action result references {} missing CAS output blob(s)",
                    missing.len()
                ),
            );
        }

        // Preserve the original verified wire bytes of `action_result` when
        // available so symlinks, execution_metadata, node_properties, and any
        // future REAPI extension fields round-trip losslessly.
        let encoded_ar = raw_action_result.unwrap_or_else(|| action_result.encode_to_vec());
        let next_state = {
            let empty_state;
            let state = match self.reapi_state_ref(resolved.domain_key.as_deref()) {
                Some(st) => st,
                None => {
                    empty_state = ReapiCatalogState::default();
                    &empty_state
                }
            };
            let seen_dirs = RefCell::new(BTreeSet::new());
            match reapi::update_action_result_checked(
                state,
                &|raw_ar| extract_action_outputs_for_transitive_check(alg, raw_ar, &store),
                &|raw_dir| parse_directory_dedup(alg, raw_dir, &seen_dirs),
                DEFAULT_MAX_TREE_DEPTH,
                &action,
                &encoded_ar,
            ) {
                Ok(next) => next,
                Err(reapi::ReapiError::NotFound) => {
                    return grpc_error(
                        GRPC_FAILED_PRECONDITION,
                        "action result references missing or incomplete transitive CAS output directory/blob",
                    );
                }
                Err(err) => return grpc_from_reapi_err(err),
            }
        };
        *self.reapi_state_mut(resolved.domain_key.as_deref()) = next_state;
        grpc_ok_raw(&encoded_ar)
    }

    fn handle_bytestream_read(
        &self,
        req: ReadRequest,
        digest: BlobDigest,
        zstd_compressed: bool,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
        let Ok(offset) = usize::try_from(req.read_offset) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_offset");
        };
        if req.read_limit < 0 {
            return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_limit");
        }
        let store = self
            .reapi_state_ref(resolved.domain_key.as_deref())
            .map(ReapiCatalogState::to_store)
            .unwrap_or_default();
        let Some(raw) = reapi::read_blob(&store, &digest) else {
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
        if offset > payload.len() {
            return grpc_error(GRPC_INVALID_ARGUMENT, "read_offset past end");
        }
        let slice = if req.read_limit > 0 {
            let limit = usize::try_from(req.read_limit).unwrap_or(usize::MAX);
            let end = offset.saturating_add(limit).min(payload.len());
            &payload[offset..end]
        } else {
            &payload[offset..]
        };

        // Split large payloads across sequential 5-byte-framed ReadResponse
        // messages (<= 2 MiB each) so standard gRPC clients with a 4 MiB
        // `max_recv_message_size` receive large blobs cleanly.
        let mut framed = Vec::new();
        if slice.is_empty() {
            framed.extend_from_slice(&encode_grpc_frame(&ReadResponse { data: Vec::new() }));
        } else {
            for chunk in slice.chunks(BYTESTREAM_READ_CHUNK_SIZE) {
                framed.extend_from_slice(&encode_grpc_frame(&ReadResponse {
                    data: chunk.to_vec(),
                }));
            }
        }
        grpc_ok_framed(framed)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_bytestream_write(
        &mut self,
        decoded_reqs: Vec<WriteRequest>,
        resource_name: String,
        digest: BlobDigest,
        zstd_compressed: bool,
        resolved: &ResolvedReapiInstance,
        now: u64,
        restored_upload_out: &mut Option<(String, ReapiUploadSession)>,
    ) -> Response<Body> {
        // Phase 1: validate EVERY frame before mutating `reapi_uploads` so an
        // invalid later frame never leaves partial state from earlier frames.
        if !self.reapi_uploads.contains_key(&resource_name)
            && self.reapi_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE
        {
            return grpc_error(
                GRPC_RESOURCE_EXHAUSTED,
                "too many active ByteStream upload sessions",
            );
        }

        let max_pack_u64 = self.max_pack as u64;
        if digest.size > max_pack_u64 {
            return grpc_error(
                GRPC_INVALID_ARGUMENT,
                "blob size exceeds maximum allowed payload",
            );
        }

        let mut finished = false;
        let mut expected_offset = self
            .reapi_uploads
            .get(&resource_name)
            .map_or(0, |s| s.data.len());

        for req in &decoded_reqs {
            if finished {
                return grpc_error(GRPC_INVALID_ARGUMENT, "trailing frame after finish_write");
            }
            let Ok(offset) = usize::try_from(req.write_offset) else {
                return grpc_error(GRPC_INVALID_ARGUMENT, "negative write_offset");
            };
            if offset != expected_offset {
                return grpc_error(GRPC_INVALID_ARGUMENT, "out-of-order write_offset");
            }
            let Some(next_offset) = expected_offset.checked_add(req.data.len()) else {
                return grpc_error(
                    GRPC_INVALID_ARGUMENT,
                    "ByteStream upload exceeds maximum allowed size",
                );
            };
            if next_offset > self.max_pack {
                return grpc_error(
                    GRPC_INVALID_ARGUMENT,
                    "ByteStream upload exceeds maximum allowed size",
                );
            }
            expected_offset = next_offset;
            if req.finish_write {
                finished = true;
            }
        }

        // Phase 2: all frames are valid; apply chunks to the upload session.
        let session = self
            .reapi_uploads
            .entry(resource_name.clone())
            .or_insert_with(|| ReapiUploadSession {
                data: Vec::new(),
                created_at: now,
            });
        for req in &decoded_reqs {
            session.data.extend_from_slice(&req.data);
        }
        let committed_len = session.data.len();

        if !finished {
            return grpc_ok(&WriteResponse {
                committed_size: i64::try_from(committed_len).unwrap_or(i64::MAX),
            });
        }

        let removed_session = self.reapi_uploads.remove(&resource_name);
        let uploaded = removed_session
            .as_ref()
            .map_or_else(Vec::new, |s| s.data.clone());
        let raw = if zstd_compressed {
            let Ok(decoder) = zstd::stream::read::Decoder::new(uploaded.as_slice()) else {
                return grpc_error(GRPC_INVALID_ARGUMENT, "invalid zstd stream");
            };
            let capped_size = digest.size.min(max_pack_u64);
            let limit = capped_size.saturating_add(1);
            let mut out = Vec::new();
            if decoder.take(limit).read_to_end(&mut out).is_err()
                || out.len() as u64 != digest.size
                || out.len() > self.max_pack
            {
                return grpc_error(GRPC_INVALID_ARGUMENT, "zstd decode failed or size mismatch");
            }
            out
        } else {
            uploaded
        };

        let committed_size = i64::try_from(raw.len()).unwrap_or(i64::MAX);
        let next_state = {
            let empty_state;
            let state = match self.reapi_state_ref(resolved.domain_key.as_deref()) {
                Some(st) => st,
                None => {
                    empty_state = ReapiCatalogState::default();
                    &empty_state
                }
            };
            match reapi::write_blob(state, &digest, &raw) {
                Ok(next) => next,
                Err(err) => return grpc_from_reapi_err(err),
            }
        };
        *self.reapi_state_mut(resolved.domain_key.as_deref()) = next_state;
        if let Some(sess) = removed_session {
            *restored_upload_out = Some((resource_name, sess));
        }
        grpc_ok(&WriteResponse { committed_size })
    }

    fn handle_bytestream_query_write_status(
        &self,
        req: QueryWriteStatusRequest,
        digest: BlobDigest,
        resolved: &ResolvedReapiInstance,
    ) -> Response<Body> {
        if let Some(session) = self.reapi_uploads.get(&req.resource_name) {
            return grpc_ok(&QueryWriteStatusResponse {
                committed_size: i64::try_from(session.data.len()).unwrap_or(i64::MAX),
                complete: false,
            });
        }
        if let Some(state) = self.reapi_state_ref(resolved.domain_key.as_deref())
            && reapi::read_blob(&state.to_store(), &digest).is_some()
        {
            return grpc_ok(&QueryWriteStatusResponse {
                committed_size: i64::try_from(digest.size).unwrap_or(i64::MAX),
                complete: true,
            });
        }
        grpc_error(GRPC_NOT_FOUND, "upload not found")
    }
}

/// Extracts direct output blob digests and output directory roots from raw
/// `ActionResult` protobuf bytes for fail-closed transitive CAS checking via
/// [`reapi::update_action_result_checked`] and [`reapi::transitive_outputs_checked`].
fn extract_action_outputs_for_transitive_check(
    alg: DigestAlg,
    raw_ar: &[u8],
    store: &reapi::Store,
) -> Option<ActionOutputs> {
    let result = ActionResult::decode(raw_ar).ok()?;
    let mut direct_blobs = Vec::new();
    let mut output_trees = Vec::new();

    for file in &result.output_files {
        if let Some(d) = &file.digest {
            direct_blobs.push(d.clone().into_blob(alg)?);
        }
    }
    if let Some(d) = &result.stdout_digest {
        direct_blobs.push(d.clone().into_blob(alg)?);
    }
    if let Some(d) = &result.stderr_digest {
        direct_blobs.push(d.clone().into_blob(alg)?);
    }

    for out_dir in &result.output_directories {
        if let Some(td) = &out_dir.tree_digest {
            let tree_blob = td.clone().into_blob(alg)?;
            direct_blobs.push(tree_blob.clone());
            if let Some(raw_tree) = reapi::read_blob(store, &tree_blob) {
                let parsed_tree = Tree::decode(raw_tree.as_slice()).ok()?;
                for dir in parsed_tree.root.iter().chain(parsed_tree.children.iter()) {
                    for file in &dir.files {
                        let d = file.digest.as_ref()?;
                        direct_blobs.push(d.clone().into_blob(alg)?);
                    }
                    for sub in &dir.directories {
                        let d = sub.digest.as_ref()?;
                        output_trees.push(d.clone().into_blob(alg)?);
                    }
                }
            }
        }
        if let Some(rd) = &out_dir.root_directory_digest {
            output_trees.push(rd.clone().into_blob(alg)?);
        }
    }

    Some(ActionOutputs {
        direct_blobs,
        output_trees,
    })
}

/// Parses a CAS `Directory` protobuf blob into `(file_digests, subdir_digests)`
/// while tracking already-expanded directories so diamond DAGs expand in linear
/// time without weakening transitive blob existence checks.
fn parse_directory_dedup(
    alg: DigestAlg,
    raw_dir: &[u8],
    seen_dirs: &RefCell<BTreeSet<[u8; 32]>>,
) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)> {
    let dir_hash = blake3_hash(raw_dir);
    if !seen_dirs.borrow_mut().insert(dir_hash) {
        return Some((Vec::new(), Vec::new()));
    }
    reapi::parse_directory_proto(alg, raw_dir)
}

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

/// Extracts the raw concatenated wire bytes of length-delimited protobuf field
/// `target_tag` from a serialized message without stripping unknown nested
/// fields.
fn extract_proto_length_delimited_field(mut buf: &[u8], target_tag: u32) -> Option<Vec<u8>> {
    fn read_varint(input: &mut &[u8]) -> Option<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let (&b, rest) = input.split_first()?;
            *input = rest;
            val |= u64::from(b & 0x7f).checked_shl(shift)?;
            if (b & 0x80) == 0 {
                return Some(val);
            }
            shift += 7;
        }
        None
    }

    let mut out: Option<Vec<u8>> = None;
    while !buf.is_empty() {
        let key = read_varint(&mut buf)?;
        let field_num = u32::try_from(key >> 3).ok()?;
        let wire_type = key & 0x7;
        match wire_type {
            0 => {
                let _ = read_varint(&mut buf)?;
            }
            1 => {
                if buf.len() < 8 {
                    return None;
                }
                buf = &buf[8..];
            }
            2 => {
                let len = usize::try_from(read_varint(&mut buf)?).ok()?;
                if buf.len() < len {
                    return None;
                }
                let (slice, rest) = buf.split_at(len);
                buf = rest;
                if field_num == target_tag {
                    out.get_or_insert_with(Vec::new).extend_from_slice(slice);
                }
            }
            5 => {
                if buf.len() < 4 {
                    return None;
                }
                buf = &buf[4..];
            }
            _ => return None,
        }
    }
    out
}

fn grpc_ok<M: prost::Message>(msg: &M) -> Response<Body> {
    grpc_ok_raw(&msg.encode_to_vec())
}

fn grpc_ok_raw(payload: &[u8]) -> Response<Body> {
    grpc_ok_framed(encode_grpc_frame_raw(payload))
}

/// Builds a gRPC-over-HTTP/2 `OK` response carrying `framed` 5-byte-prefixed
/// DATA payload(s) and attaching `grpc-status: 0` strictly as HTTP/2 trailers
/// (never in initial response headers).
fn grpc_ok_framed(framed: Vec<u8>) -> Response<Body> {
    let mut trailers = HeaderMap::new();
    if let Ok(status_val) = HeaderValue::from_str(&GRPC_OK.to_string()) {
        trailers.insert(HeaderName::from_static("grpc-status"), status_val);
    }
    let body = Full::new(Bytes::from(framed))
        .with_trailers(async move { Some(Ok::<HeaderMap, std::convert::Infallible>(trailers)) });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::new(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Builds a gRPC Trailers-Only error response (`grpc-status` and `grpc-message`
/// in initial headers with an empty DATA body).
pub(super) fn grpc_error(code: i32, message: &str) -> Response<Body> {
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

#[cfg(test)]
mod tests {
    use terrane_core::ident::{hex_encode, sha256_hash};
    use terrane_surfaces::reapi::digest_of;
    use terrane_surfaces::reapi_proto::{
        ActionResult, BatchUpdateBlobsRequestEntry, DIGEST_FUNCTION_SHA256, Directory,
        DirectoryNode, ExecutedActionMetadata, FileNode, OutputDirectory, OutputFile,
        OutputSymlink, ProtoTimestamp, Tree,
    };

    use super::*;
    use crate::surfaces::SurfaceRollback;

    /// Collects a gRPC HTTP/2 response and returns `(status_code, body_bytes)`,
    /// asserting strict gRPC-over-HTTP/2 wire framing:
    /// - Non-empty responses MUST NOT carry `grpc-status` in initial headers
    ///   and MUST carry `grpc-status` in trailing HTTP/2 headers.
    /// - Empty-body Trailers-Only responses MUST carry `grpc-status` in initial
    ///   headers.
    async fn grpc_status_and_body(resp: Response<Body>) -> (Option<String>, Bytes) {
        let initial_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let collected = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect grpc body: {e}"));
        let trailer_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = collected.to_bytes();
        if !bytes.is_empty() {
            assert_eq!(
                initial_status, None,
                "non-empty gRPC response must NOT set grpc-status in initial headers"
            );
            (trailer_status, bytes)
        } else {
            (initial_status.or(trailer_status), bytes)
        }
    }

    async fn grpc_status_of(resp: Response<Body>) -> Option<String> {
        grpc_status_and_body(resp).await.0
    }

    fn run_bytestream_write(
        reg: &mut SurfaceRegistry,
        frames: &[&[u8]],
        now: u64,
        restored: &mut Option<(String, ReapiUploadSession)>,
    ) -> Response<Body> {
        match reg.parse_bytestream_write_frames(frames) {
            Ok((
                ParsedReapiCall::ByteStreamWrite {
                    decoded_reqs,
                    resource_name,
                    digest,
                    zstd_compressed,
                },
                resolved,
            )) => reg.handle_bytestream_write(
                decoded_reqs,
                resource_name,
                digest,
                zstd_compressed,
                &resolved,
                now,
                restored,
            ),
            Err(failure) => grpc_error(failure.code, failure.message),
            Ok(_) => unreachable!("parse_bytestream_write_frames only returns ByteStreamWrite"),
        }
    }

    #[tokio::test]
    async fn bytestream_read_negative_read_limit_returns_invalid_argument() {
        let mut reg = SurfaceRegistry::new();
        let payload = b"hello bytestream".to_vec();
        let hash_hex = hex_encode(&sha256_hash(&payload));
        let digest = BlobDigest {
            alg: DigestAlg::Sha256,
            hash: hash_hex.as_bytes().to_vec(),
            size: payload.len() as u64,
        };
        let Ok(next_state) = reapi::write_blob(&reg.reapi_state, &digest, &payload) else {
            panic!("write blob must succeed");
        };
        reg.reapi_state = next_state;

        let req = ReadRequest {
            resource_name: format!("blobs/{hash_hex}/{}", payload.len()),
            read_offset: 0,
            read_limit: -5,
        };
        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };
        let resp = reg.handle_bytestream_read(req, digest, false, &resolved);
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("3"));
    }

    #[tokio::test]
    async fn bytestream_write_multiframe_malformed_later_frame_leaves_no_partial_state() {
        let mut reg = SurfaceRegistry::new();
        let full = b"abcdefghij";
        let hash_hex = hex_encode(&sha256_hash(full));
        let resource = format!("uploads/session-1/blobs/{hash_hex}/{}", full.len());

        // Case 1: frame 0 is valid, frame 1 has corrupt protobuf bytes -> no session created.
        let frame0 = WriteRequest {
            resource_name: resource.clone(),
            write_offset: 0,
            finish_write: false,
            data: b"abcde".to_vec(),
        }
        .encode_to_vec();
        let bad_proto_frame: Vec<u8> = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut restored = None;
        let resp = run_bytestream_write(
            &mut reg,
            &[frame0.as_slice(), bad_proto_frame.as_slice()],
            1000,
            &mut restored,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("3"));
        assert!(
            !reg.reapi_uploads.contains_key(&resource),
            "malformed frame 1 must not leave partial session from frame 0"
        );

        // Case 2: frame 0 is valid, frame 1 has an out-of-order offset -> no session created.
        let bad_offset_frame = WriteRequest {
            resource_name: String::new(),
            write_offset: 99,
            finish_write: true,
            data: b"fghij".to_vec(),
        }
        .encode_to_vec();
        let resp = run_bytestream_write(
            &mut reg,
            &[frame0.as_slice(), bad_offset_frame.as_slice()],
            1000,
            &mut restored,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("3"));
        assert!(!reg.reapi_uploads.contains_key(&resource));

        // Case 3: commit frame 0 in a valid single-frame call, then send a 2-frame
        // continuation where frame 1 is invalid -> existing 5-byte session remains untouched.
        let resp = run_bytestream_write(&mut reg, &[frame0.as_slice()], 1000, &mut restored);
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
        assert_eq!(
            reg.reapi_uploads.get(&resource).map(|s| s.data.as_slice()),
            Some(b"abcde".as_slice())
        );

        let cont0 = WriteRequest {
            resource_name: resource.clone(),
            write_offset: 5,
            finish_write: false,
            data: b"fg".to_vec(),
        }
        .encode_to_vec();
        let cont1_bad = WriteRequest {
            resource_name: String::new(),
            write_offset: -1,
            finish_write: true,
            data: b"hij".to_vec(),
        }
        .encode_to_vec();
        let resp = run_bytestream_write(
            &mut reg,
            &[cont0.as_slice(), cont1_bad.as_slice()],
            1001,
            &mut restored,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("3"));
        assert_eq!(
            reg.reapi_uploads.get(&resource).map(|s| s.data.as_slice()),
            Some(b"abcde".as_slice()),
            "existing session must remain at 5 bytes after rejected multi-frame continuation"
        );
    }

    #[tokio::test]
    async fn find_missing_blobs_on_unknown_private_domains_does_not_grow_map() {
        let reg = SurfaceRegistry::new();
        let missing_d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"not-present"));
        let empty_d = ProtoDigest::from_blob(&reapi::empty_digest(DigestAlg::Sha256));

        for i in 0..32 {
            let instance = format!("private/ephemeral-tenant-{i}");
            let Some(resolved) = reg.resolve_reapi_instance(&instance) else {
                panic!("expected valid private instance");
            };
            let req = FindMissingBlobsRequest {
                instance_name: instance,
                blob_digests: vec![missing_d.clone(), empty_d.clone()],
                digest_function: DIGEST_FUNCTION_SHA256,
            };
            let resp = reg.handle_find_missing_blobs(req, &resolved);
            assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
        }

        assert!(
            reg.reapi_domain_states.is_empty(),
            "read-only FindMissingBlobs must never insert empty entries into reapi_domain_states"
        );
    }

    #[tokio::test]
    async fn batch_read_blobs_caps_cumulative_response_bytes_including_duplicates() {
        let mut reg = SurfaceRegistry::new();
        let one_mib = vec![0xABu8; 1024 * 1024];
        let digest = digest_of(DigestAlg::Sha256, &one_mib);
        let proto_d = ProtoDigest::from_blob(&digest);
        let Ok(next_state) = reapi::write_blob(&reg.reapi_state, &digest, &one_mib) else {
            panic!("write 1 MiB blob");
        };
        reg.reapi_state = next_state;

        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };

        // 65 copies of a 1 MiB blob = 65 MiB > 64 MiB cap -> RESOURCE_EXHAUSTED (8).
        let over_cap_req = BatchReadBlobsRequest {
            instance_name: String::new(),
            digests: vec![proto_d.clone(); 65],
            acceptable_compressors: vec![COMPRESSOR_IDENTITY],
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let resp = reg.handle_batch_read_blobs(over_cap_req, &resolved);
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("8"),
            "duplicate digests exceeding MAX_BATCH_READ_RESPONSE_BYTES must return RESOURCE_EXHAUSTED"
        );

        // Single huge declared digest (> 64 MiB) is rejected before reading even if absent.
        let huge_req = BatchReadBlobsRequest {
            instance_name: String::new(),
            digests: vec![ProtoDigest {
                hash: "0".repeat(64),
                size_bytes: (MAX_BATCH_READ_RESPONSE_BYTES as i64) + 1,
            }],
            acceptable_compressors: vec![COMPRESSOR_IDENTITY],
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let resp = reg.handle_batch_read_blobs(huge_req, &resolved);
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("8"));

        // Request within cap (2 MiB) succeeds.
        let ok_req = BatchReadBlobsRequest {
            instance_name: String::new(),
            digests: vec![proto_d.clone(), proto_d],
            acceptable_compressors: vec![COMPRESSOR_IDENTITY],
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let resp = reg.handle_batch_read_blobs(ok_req, &resolved);
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
    }

    #[tokio::test]
    async fn update_action_result_rejects_missing_output_blobs_and_trees() {
        let mut reg = SurfaceRegistry::new();
        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };

        let file_bytes = b"compiled-artifact".to_vec();
        let file_d = digest_of(DigestAlg::Sha256, &file_bytes);
        let action_d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"action-missing-out"));

        // 1. Missing output_file blob -> FAILED_PRECONDITION (9) and not stored in AC.
        let ar_missing_file = ActionResult {
            output_files: vec![OutputFile {
                path: "out.o".to_owned(),
                digest: Some(ProtoDigest::from_blob(&file_d)),
                is_executable: false,
                contents: Vec::new(),
                ..Default::default()
            }],
            output_directories: Vec::new(),
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
            ..Default::default()
        };
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar_missing_file.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "UpdateActionResult with missing output_file blob must fail with FAILED_PRECONDITION"
        );

        let gar_resp = reg.handle_get_action_result(
            GetActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            &resolved,
        );
        assert_eq!(grpc_status_of(gar_resp).await.as_deref(), Some("5"));

        // 2. Missing output_directory tree blob (and missing nested file inside Tree) -> FAILED_PRECONDITION (9).
        let nested_bytes = b"nested-dir-file".to_vec();
        let nested_d = digest_of(DigestAlg::Sha256, &nested_bytes);
        let tree_proto = Tree {
            root: Some(Directory {
                files: vec![FileNode {
                    name: "nested.txt".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&nested_d)),
                    is_executable: false,
                    ..Default::default()
                }],
                directories: Vec::new(),
                symlinks: Vec::new(),
                ..Default::default()
            }),
            children: Vec::new(),
        };
        let tree_bytes = tree_proto.encode_to_vec();
        let tree_d = digest_of(DigestAlg::Sha256, &tree_bytes);

        // Upload the Tree proto itself, but NOT the nested file it references.
        let Ok(next_state) = reapi::write_blob(&reg.reapi_state, &tree_d, &tree_bytes) else {
            panic!("write tree blob");
        };
        reg.reapi_state = next_state;

        let ar_missing_nested = ActionResult {
            output_files: Vec::new(),
            output_directories: vec![OutputDirectory {
                path: "out_dir".to_owned(),
                tree_digest: Some(ProtoDigest::from_blob(&tree_d)),
                is_topologically_sorted: true,
                root_directory_digest: None,
            }],
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
            ..Default::default()
        };
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar_missing_nested.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "UpdateActionResult with missing nested file in Tree must fail with FAILED_PRECONDITION"
        );

        // 3. Rejected UpdateActionResult on an uninitialized private domain must NOT grow reapi_domain_states.
        let Some(priv_resolved) = reg.resolve_reapi_instance("private/uninit") else {
            panic!("resolve private/uninit");
        };
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: "private/uninit".to_owned(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar_missing_file.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &priv_resolved,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("9"));
        assert!(
            !reg.reapi_domain_states.contains_key("private/uninit"),
            "rejected UpdateActionResult must not allocate a domain state entry"
        );

        // 4. Uploading the missing blobs allows UpdateActionResult to succeed.
        for (d, b) in [(file_d, file_bytes), (nested_d, nested_bytes)] {
            let Ok(next_state) = reapi::write_blob(&reg.reapi_state, &d, &b) else {
                panic!("write blob");
            };
            reg.reapi_state = next_state;
        }
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar_missing_file),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        let action_d2 = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"action-tree-ok"));
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d2),
                action_result: Some(ar_missing_nested),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
    }

    #[tokio::test]
    async fn update_action_result_transitively_expands_nested_output_directories() {
        let mut reg = SurfaceRegistry::new();
        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };

        // Build a 3-level nested directory tree:
        //   root_dir -> sub_dir -> leaf_dir -> leaf.txt
        let leaf_file_bytes = b"deeply-nested-leaf-payload".to_vec();
        let leaf_file_d = digest_of(DigestAlg::Sha256, &leaf_file_bytes);

        let leaf_dir_bytes = Directory {
            files: vec![FileNode {
                name: "leaf.txt".to_owned(),
                digest: Some(ProtoDigest::from_blob(&leaf_file_d)),
                is_executable: false,
                ..Default::default()
            }],
            directories: Vec::new(),
            symlinks: Vec::new(),
            ..Default::default()
        }
        .encode_to_vec();
        let leaf_dir_d = digest_of(DigestAlg::Sha256, &leaf_dir_bytes);

        let sub_dir_bytes = Directory {
            files: Vec::new(),
            directories: vec![DirectoryNode {
                name: "leaf".to_owned(),
                digest: Some(ProtoDigest::from_blob(&leaf_dir_d)),
            }],
            symlinks: Vec::new(),
            ..Default::default()
        }
        .encode_to_vec();
        let sub_dir_d = digest_of(DigestAlg::Sha256, &sub_dir_bytes);

        // Include a diamond edge (two sibling names referencing `sub_dir_d`) to
        // verify DAG deduplication succeeds without exponential traversal.
        let root_dir_bytes = Directory {
            files: Vec::new(),
            directories: vec![
                DirectoryNode {
                    name: "sub_a".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&sub_dir_d)),
                },
                DirectoryNode {
                    name: "sub_b".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&sub_dir_d)),
                },
            ],
            symlinks: Vec::new(),
            ..Default::default()
        }
        .encode_to_vec();
        let root_dir_d = digest_of(DigestAlg::Sha256, &root_dir_bytes);

        let action_d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"action-nested-dir"));
        let ar = ActionResult {
            output_files: Vec::new(),
            output_directories: vec![OutputDirectory {
                path: "nested_out".to_owned(),
                tree_digest: None,
                is_topologically_sorted: false,
                root_directory_digest: Some(ProtoDigest::from_blob(&root_dir_d)),
            }],
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
            ..Default::default()
        };

        // Upload root_dir only -> missing sub_dir -> FAILED_PRECONDITION (9).
        let Ok(next) = reapi::write_blob(&reg.reapi_state, &root_dir_d, &root_dir_bytes) else {
            panic!("write root_dir");
        };
        reg.reapi_state = next;
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "missing nested subdirectory Directory blob must return FAILED_PRECONDITION"
        );

        // Upload sub_dir -> missing leaf_dir -> FAILED_PRECONDITION (9).
        let Ok(next) = reapi::write_blob(&reg.reapi_state, &sub_dir_d, &sub_dir_bytes) else {
            panic!("write sub_dir");
        };
        reg.reapi_state = next;
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "missing grandchild Directory blob must return FAILED_PRECONDITION"
        );

        // Upload leaf_dir -> missing leaf.txt -> FAILED_PRECONDITION (9).
        let Ok(next) = reapi::write_blob(&reg.reapi_state, &leaf_dir_d, &leaf_dir_bytes) else {
            panic!("write leaf_dir");
        };
        reg.reapi_state = next;
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "missing deeply nested FileNode blob must return FAILED_PRECONDITION"
        );

        // Also test a `Tree` whose root references `sub_dir_d` without listing
        // `leaf_dir` in `Tree.children`: `update_action_result_checked` must
        // transitively expand `sub_dir_d` from CAS and catch missing `leaf.txt`!
        let tree_only_root_bytes = Tree {
            root: Some(Directory {
                files: Vec::new(),
                directories: vec![DirectoryNode {
                    name: "sub".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&sub_dir_d)),
                }],
                symlinks: Vec::new(),
                ..Default::default()
            }),
            children: Vec::new(),
        }
        .encode_to_vec();
        let tree_only_root_d = digest_of(DigestAlg::Sha256, &tree_only_root_bytes);
        let Ok(next) =
            reapi::write_blob(&reg.reapi_state, &tree_only_root_d, &tree_only_root_bytes)
        else {
            panic!("write tree_only_root");
        };
        reg.reapi_state = next;
        let ar_tree_indirect = ActionResult {
            output_files: Vec::new(),
            output_directories: vec![OutputDirectory {
                path: "tree_out".to_owned(),
                tree_digest: Some(ProtoDigest::from_blob(&tree_only_root_d)),
                is_topologically_sorted: false,
                root_directory_digest: None,
            }],
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
            ..Default::default()
        };
        let action_tree_d =
            ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"action-tree-indirect"));
        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_tree_d.clone()),
                action_result: Some(ar_tree_indirect.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "Tree referencing CAS Directory with missing transitive leaf file must fail with FAILED_PRECONDITION"
        );

        // Upload leaf.txt -> both root_directory_digest and Tree ActionResults succeed.
        let Ok(next) = reapi::write_blob(&reg.reapi_state, &leaf_file_d, &leaf_file_bytes) else {
            panic!("write leaf_file");
        };
        reg.reapi_state = next;

        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d.clone()),
                action_result: Some(ar),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));

        let gar_resp = reg.handle_get_action_result(
            GetActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            &resolved,
        );
        assert_eq!(grpc_status_of(gar_resp).await.as_deref(), Some("0"));

        let resp = reg.handle_update_action_result(
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_tree_d),
                action_result: Some(ar_tree_indirect),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            &resolved,
        );
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
    }

    #[tokio::test]
    async fn batch_update_blobs_enforces_cumulative_decompressed_cap_and_entry_limit() {
        let mut reg = SurfaceRegistry::new();
        reg.max_pack = 128 * 1024;
        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };

        // 3 zstd-compressed 64 KiB blobs = 192 KiB decompressed > 128 KiB cap.
        let payload = vec![0x42u8; 64 * 1024];
        let compressed = zstd::stream::encode_all(payload.as_slice(), 3)
            .unwrap_or_else(|e| panic!("zstd encode: {e}"));
        assert!(compressed.len() < 1024);
        let d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, &payload));
        let req = BatchUpdateBlobsRequest {
            instance_name: String::new(),
            requests: vec![
                BatchUpdateBlobsRequestEntry {
                    digest: Some(d.clone()),
                    data: compressed.clone(),
                    compressor: COMPRESSOR_ZSTD,
                };
                3
            ],
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let resp = reg.handle_batch_update_blobs(req, &resolved);
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("8"));

        // Entry count cap (> MAX_BATCH_UPDATE_ENTRIES) -> RESOURCE_EXHAUSTED (8).
        let empty_d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b""));
        let too_many = BatchUpdateBlobsRequest {
            instance_name: String::new(),
            requests: vec![
                BatchUpdateBlobsRequestEntry {
                    digest: Some(empty_d),
                    data: Vec::new(),
                    compressor: COMPRESSOR_IDENTITY,
                };
                MAX_BATCH_UPDATE_ENTRIES + 1
            ],
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let resp = reg.handle_batch_update_blobs(too_many, &resolved);
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("8"));
    }

    #[tokio::test]
    async fn update_action_result_preserves_symlinks_execution_metadata_and_unknown_fields() {
        let mut reg = SurfaceRegistry::new();
        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };

        let ar = ActionResult {
            output_files: Vec::new(),
            output_directories: Vec::new(),
            exit_code: 0,
            stdout_raw: b"ok".to_vec(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
            execution_metadata: Some(ExecutedActionMetadata {
                worker: "worker-1".to_owned(),
                queued_timestamp: Some(ProtoTimestamp {
                    seconds: 1_700_000_000,
                    nanos: 123,
                }),
                ..Default::default()
            }),
            output_file_symlinks: vec![OutputSymlink {
                path: "bin/legacy".to_owned(),
                target: "../lib/tool".to_owned(),
                node_properties: None,
            }],
            output_directory_symlinks: vec![OutputSymlink {
                path: "dir_link".to_owned(),
                target: "real_dir".to_owned(),
                node_properties: None,
            }],
            output_symlinks: vec![OutputSymlink {
                path: "bin/tool".to_owned(),
                target: "../libexec/tool".to_owned(),
                node_properties: None,
            }],
        };

        // Append an unknown field (tag 99, wire type 2 length-delimited) to verify
        // lossless raw wire preservation beyond known prost fields too.
        let mut raw_ar = ar.encode_to_vec();
        raw_ar.extend_from_slice(&[0x9a, 0x06, 0x04, b'e', b'x', b't', b'!']);

        let action_d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"action-symlinks"));
        let req = UpdateActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(action_d.clone()),
            action_result: Some(ar.clone()),
            digest_function: DIGEST_FUNCTION_SHA256,
        };
        let resp = reg.handle_update_action_result(req, Some(raw_ar.clone()), &resolved);
        let (status, body) = grpc_status_and_body(resp).await;
        assert_eq!(status.as_deref(), Some("0"));
        let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(frames, vec![raw_ar.as_slice()]);

        let gar_resp = reg.handle_get_action_result(
            GetActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_d),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            &resolved,
        );
        let (gar_status, gar_body) = grpc_status_and_body(gar_resp).await;
        assert_eq!(gar_status.as_deref(), Some("0"));
        let gar_frames = decode_grpc_frames(&gar_body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(gar_frames, vec![raw_ar.as_slice()]);

        let decoded =
            ActionResult::decode(gar_frames[0]).unwrap_or_else(|e| panic!("decode ar: {e}"));
        assert_eq!(decoded, ar);
    }

    #[tokio::test]
    async fn bytestream_read_chunks_large_blobs_and_sends_grpc_trailers() {
        let mut reg = SurfaceRegistry::new();
        let payload = vec![0x5Au8; 5 * 1024 * 1024 + 123];
        let digest = digest_of(DigestAlg::Sha256, &payload);
        let hash_hex = String::from_utf8(digest.hash.clone()).unwrap_or_default();
        let Ok(next_state) = reapi::write_blob(&reg.reapi_state, &digest, &payload) else {
            panic!("write 5 MiB blob");
        };
        reg.reapi_state = next_state;

        let req = ReadRequest {
            resource_name: format!("blobs/{hash_hex}/{}", payload.len()),
            read_offset: 0,
            read_limit: 0,
        };
        let resolved = ResolvedReapiInstance {
            domain_key: None,
            target_domain: Domain::Public,
        };
        let resp = reg.handle_bytestream_read(req, digest, false, &resolved);
        let (status, body) = grpc_status_and_body(resp).await;
        assert_eq!(status.as_deref(), Some("0"));

        let frames = decode_grpc_frames(&body).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            frames.len(),
            3,
            "5 MiB + 123 B blob must be split into 3 sequential 2 MiB ReadResponse frames"
        );
        let mut reassembled = Vec::new();
        for frame in frames {
            let chunk = ReadResponse::decode(frame).unwrap_or_else(|e| panic!("{e}"));
            assert!(chunk.data.len() <= BYTESTREAM_READ_CHUNK_SIZE);
            reassembled.extend_from_slice(&chunk.data);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn rollback_surface_restores_or_removes_private_reapi_domain_states() {
        let mut reg = SurfaceRegistry::new();
        let blob_a = b"existing-domain-blob".to_vec();
        let blob_a_d = digest_of(DigestAlg::Sha256, &blob_a);
        let blob_b = b"mutated-domain-blob".to_vec();
        let blob_b_d = digest_of(DigestAlg::Sha256, &blob_b);

        // Case 1: first write to a brand-new private domain -> rollback removes the key.
        let Ok(ephemeral_next) =
            reapi::write_blob(&ReapiCatalogState::default(), &blob_b_d, &blob_b)
        else {
            panic!("write ephemeral");
        };
        reg.reapi_domain_states
            .insert("private/ephemeral".to_owned(), ephemeral_next);
        reg.rollback_surface(
            SurfaceId::Reapi,
            SurfaceRollback {
                prev_nix_state: None,
                prev_reapi_state: Some(ReapiCatalogState::default()),
                reapi_domain_key: Some("private/ephemeral".to_owned()),
                reapi_domain_existed: false,
                prev_oci_state: None,
                prev_actions_state: None,
                restored_reapi_upload: None,
                restored_oci_upload: None,
                restored_actions_upload: None,
            },
        );
        assert!(
            !reg.reapi_domain_states.contains_key("private/ephemeral"),
            "rolling back first write to an uninitialized private domain must remove the key"
        );

        // Case 2: subsequent write to an existing private domain -> rollback restores prior state.
        let Ok(prev_existing) =
            reapi::write_blob(&ReapiCatalogState::default(), &blob_a_d, &blob_a)
        else {
            panic!("write prev");
        };
        let Ok(mutated_existing) = reapi::write_blob(&prev_existing, &blob_b_d, &blob_b) else {
            panic!("write mutated");
        };
        reg.reapi_domain_states
            .insert("private/team-a".to_owned(), mutated_existing);
        reg.rollback_surface(
            SurfaceId::Reapi,
            SurfaceRollback {
                prev_nix_state: None,
                prev_reapi_state: Some(prev_existing.clone()),
                reapi_domain_key: Some("private/team-a".to_owned()),
                reapi_domain_existed: true,
                prev_oci_state: None,
                prev_actions_state: None,
                restored_reapi_upload: None,
                restored_oci_upload: None,
                restored_actions_upload: None,
            },
        );
        assert_eq!(
            reg.reapi_domain_states.get("private/team-a"),
            Some(&prev_existing),
            "rolling back a write on an existing private domain must restore its prior catalog state"
        );
        assert!(
            reg.reapi_state.cas_blobs.is_empty(),
            "private-domain rollback must not touch default reapi_state"
        );
    }
}
