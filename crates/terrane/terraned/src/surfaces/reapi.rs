//! REAPI v2 JSON capabilities and gRPC/protobuf surface adapter for `terraned`.
//!
//! Handles `Capabilities/GetCapabilities`, `ContentAddressableStorage`
//! (`FindMissingBlobs`, `BatchReadBlobs`, `BatchUpdateBlobs`), `ActionCache`
//! (`GetActionResult`, `UpdateActionResult`), and `google.bytestream.ByteStream`
//! (`Read`, `Write`, `QueryWriteStatus`) over standard 5-byte gRPC framing.

use std::io::Read as _;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, Method, Response, StatusCode};
use prost::Message as _;
use serde_json::json;
use terrane_authz::Verb;
use terrane_format::domain::Domain;
use terrane_surfaces::reapi::{
    self, BlobDigest, Call as ReapiCall, Capabilities, CatalogState as ReapiCatalogState,
    Compressor, DigestAlg, Request as ReapiRequest, Response as ReapiResponse,
    extract_action_result_outputs_bytes,
};
use terrane_surfaces::reapi_proto::{
    BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
    BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry,
    COMPRESSOR_IDENTITY, COMPRESSOR_ZSTD, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GRPC_INTERNAL, GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND, GRPC_OK, GRPC_PERMISSION_DENIED,
    GRPC_UNAUTHENTICATED, GRPC_UNIMPLEMENTED, GetActionResultRequest, GetCapabilitiesRequest,
    ProtoDigest, ProtoStatus, QueryWriteStatusRequest, QueryWriteStatusResponse, ReadRequest,
    ReadResponse, ServerCapabilities, UpdateActionResultRequest, WriteRequest, WriteResponse,
    digest_alg_from_proto,
};

use super::auth::{
    AuthCheckError, SurfaceAuthContext, auth_error_http_for_policy, check_auth, set_header,
    status_response,
};
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, ReapiUploadSession, SurfaceId, SurfaceRegistry, SurfaceWriter,
};

/// Maximum aggregate batch size advertised in REAPI `CacheCapabilities` (64 MiB).
const REAPI_MAX_BATCH_BYTES: i64 = 64 * 1024 * 1024;

/// Standard gRPC `RESOURCE_EXHAUSTED` status code.
const GRPC_RESOURCE_EXHAUSTED: i32 = 8;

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

    /// Handles one REAPI v2 or Google ByteStream gRPC POST request.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_reapi_grpc(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
        writer_out: &mut Option<SurfaceWriter>,
        restored_upload_out: &mut Option<(String, ReapiUploadSession)>,
    ) -> Response<Body> {
        self.prune_expired(auth.now);

        let required_verb = match raw_path {
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
            | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
            | "/google.bytestream.ByteStream/Write" => Verb::Commit,
            _ => Verb::Read,
        };

        if let Err(err) = check_auth(
            SurfaceId::Reapi,
            &self.reapi_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
            writer_out,
        ) {
            if self.reapi_policy.hide_existence {
                return grpc_error(GRPC_NOT_FOUND, "not found");
            }
            let (code, msg) = match err {
                AuthCheckError::Unauthenticated => (GRPC_UNAUTHENTICATED, "unauthenticated"),
                AuthCheckError::Forbidden => (GRPC_PERMISSION_DENIED, "permission denied"),
            };
            return grpc_error(code, msg);
        }

        if *method != Method::POST {
            return status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/grpc",
                Vec::new(),
            );
        }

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
            return grpc_error(GRPC_UNIMPLEMENTED, "unknown REAPI method");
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
                self.handle_get_capabilities(frames[0])
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs" => {
                self.handle_find_missing_blobs(frames[0])
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs" => {
                self.handle_batch_read_blobs(frames[0])
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs" => {
                self.handle_batch_update_blobs(frames[0])
            }
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult" => {
                self.handle_get_action_result(frames[0])
            }
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult" => {
                self.handle_update_action_result(frames[0])
            }
            "/google.bytestream.ByteStream/Read" => self.handle_bytestream_read(frames[0]),
            "/google.bytestream.ByteStream/Write" => {
                self.handle_bytestream_write(&frames, auth.now, restored_upload_out)
            }
            "/google.bytestream.ByteStream/QueryWriteStatus" => {
                self.handle_bytestream_query_write_status(frames[0])
            }
            _ => grpc_error(GRPC_UNIMPLEMENTED, "unknown REAPI method"),
        }
    }

    fn resolve_reapi_instance(&self, instance_name: &str) -> Option<Option<String>> {
        if instance_name.as_bytes() == self.reapi_config.instance_name.as_slice()
            || instance_name == "public"
        {
            return Some(None);
        }
        if let Some(priv_name) = instance_name.strip_prefix("private/")
            && Domain::private_from_str(priv_name).is_ok()
        {
            return Some(Some(instance_name.to_string()));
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

    fn handle_get_capabilities(&self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = GetCapabilitiesRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid GetCapabilitiesRequest");
        };
        if self.resolve_reapi_instance(&req.instance_name).is_none() {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        }
        let mut cfg = self.reapi_config.clone();
        cfg.instance_name = req.instance_name.into_bytes();
        let caps = reapi::capabilities(&cfg);
        let msg = ServerCapabilities::from_domain(&caps, REAPI_MAX_BATCH_BYTES);
        grpc_ok(&msg)
    }

    fn handle_find_missing_blobs(&self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = FindMissingBlobsRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid FindMissingBlobsRequest");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&req.instance_name) else {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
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
        let mut cfg = self.reapi_config.clone();
        cfg.instance_name = req.instance_name.as_bytes().to_vec();
        let call = ReapiRequest {
            instance_name: req.instance_name.into_bytes(),
            call: ReapiCall::FindMissing(digests),
        };
        let empty_state;
        let state = match self.reapi_state_ref(domain_key.as_deref()) {
            Some(st) => st,
            None => {
                empty_state = ReapiCatalogState::default();
                &empty_state
            }
        };
        let (resp, _) = reapi::serve(&cfg, &|_| None, &|_| None, 0, &call, state);
        match resp {
            ReapiResponse::Missing(missing) => {
                let msg = FindMissingBlobsResponse {
                    missing_blob_digests: missing.iter().map(ProtoDigest::from_blob).collect(),
                };
                grpc_ok(&msg)
            }
            ReapiResponse::Refused(err) => grpc_from_reapi_err(err),
            _ => grpc_error(GRPC_INTERNAL, "unexpected response"),
        }
    }

    fn handle_batch_read_blobs(&self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = BatchReadBlobsRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid BatchReadBlobsRequest");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&req.instance_name) else {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        };
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        let prefer_zstd = req.acceptable_compressors.contains(&COMPRESSOR_ZSTD);
        let store = self
            .reapi_state_ref(domain_key.as_deref())
            .map(ReapiCatalogState::to_store)
            .unwrap_or_default();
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
            match reapi::read_blob(&store, &blob) {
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

    fn handle_batch_update_blobs(&mut self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = BatchUpdateBlobsRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid BatchUpdateBlobsRequest");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&req.instance_name) else {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        };
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        let max_pack = self.max_pack;
        let max_pack_u64 = max_pack as u64;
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
            if blob_digest.size > max_pack_u64 {
                responses.push(BatchUpdateBlobsResponseEntry {
                    digest: proto_d,
                    status: Some(ProtoStatus::error(
                        GRPC_INVALID_ARGUMENT,
                        "blob size exceeds maximum allowed payload",
                    )),
                });
                continue;
            }
            let raw = match entry.compressor {
                COMPRESSOR_IDENTITY => entry.data,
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
                    let capped_size = blob_digest.size.min(max_pack_u64);
                    let limit = capped_size.saturating_add(1);
                    let mut out = Vec::new();
                    if decoder.take(limit).read_to_end(&mut out).is_err()
                        || out.len() as u64 != blob_digest.size
                        || out.len() > max_pack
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
            let state = self.reapi_state_mut(domain_key.as_deref());
            match reapi::write_blob(state, &blob_digest, &raw) {
                Ok(next_state) => {
                    *state = next_state;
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

    fn handle_get_action_result(&self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = GetActionResultRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid GetActionResultRequest");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&req.instance_name) else {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        };
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
        };
        let Some(state) = self.reapi_state_ref(domain_key.as_deref()) else {
            return grpc_error(GRPC_NOT_FOUND, "action result not found");
        };
        let store = state.to_store();
        let raw = state.get_action_result_exact(
            &|raw_ar| extract_action_result_outputs_bytes(alg, raw_ar, &store),
            &action,
        );
        match raw {
            Some(bytes) => grpc_ok_raw(&bytes),
            None => grpc_error(GRPC_NOT_FOUND, "action result not found"),
        }
    }

    fn handle_update_action_result(&mut self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = UpdateActionResultRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid UpdateActionResultRequest");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&req.instance_name) else {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        };
        if !self.reapi_config.action_cache_update_enabled {
            return grpc_error(GRPC_PERMISSION_DENIED, "action cache updates are disabled");
        }
        let Some(alg) = digest_alg_from_proto(req.digest_function) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
        };
        let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
        };
        let action_result = req.action_result.unwrap_or_default();
        let encoded_ar = action_result.encode_to_vec();
        let state = self.reapi_state_mut(domain_key.as_deref());
        let store = state.to_store();
        match reapi::update_action_result_checked(
            state,
            &|raw_ar| {
                extract_action_result_outputs_bytes(alg, raw_ar, &store).map(|direct_blobs| {
                    terrane_surfaces::reapi::ActionOutputs {
                        direct_blobs,
                        output_trees: Vec::new(),
                    }
                })
            },
            &|_| None,
            0,
            &action,
            &encoded_ar,
        ) {
            Ok(next_state) => {
                *state = next_state;
                grpc_ok(&action_result)
            }
            Err(err) => grpc_from_reapi_err(err),
        }
    }

    fn handle_bytestream_read(&self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = ReadRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid ByteStream ReadRequest");
        };
        let Some((instance, _alg, digest, zstd_compressed)) =
            parse_bytestream_read_resource(&req.resource_name)
        else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid ByteStream resource_name");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&instance) else {
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        };
        let Ok(offset) = usize::try_from(req.read_offset) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_offset");
        };
        if req.read_limit < 0 {
            return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_limit");
        }
        let store = self
            .reapi_state_ref(domain_key.as_deref())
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
            payload[offset..end].to_vec()
        } else {
            payload[offset..].to_vec()
        };
        grpc_ok(&ReadResponse { data: slice })
    }

    fn handle_bytestream_write(
        &mut self,
        frames: &[&[u8]],
        now: u64,
        restored_upload_out: &mut Option<(String, ReapiUploadSession)>,
    ) -> Response<Body> {
        // Phase 1: parse and validate EVERY frame before mutating `reapi_uploads`
        // so a malformed later frame never leaves partial state from earlier frames.
        let mut decoded_reqs = Vec::with_capacity(frames.len());
        for frame in frames {
            let Ok(req) = WriteRequest::decode(*frame) else {
                return grpc_error(GRPC_INVALID_ARGUMENT, "invalid ByteStream WriteRequest");
            };
            decoded_reqs.push(req);
        }

        let mut resource_name = String::new();
        let mut finished = false;
        let mut expected_offset: usize = 0;

        for req in &decoded_reqs {
            if finished {
                return grpc_error(GRPC_INVALID_ARGUMENT, "trailing frame after finish_write");
            }
            if !req.resource_name.is_empty() {
                if resource_name.is_empty() {
                    resource_name.clone_from(&req.resource_name);
                    if !self.reapi_uploads.contains_key(&resource_name)
                        && self.reapi_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE
                    {
                        return grpc_error(
                            GRPC_RESOURCE_EXHAUSTED,
                            "too many active ByteStream upload sessions",
                        );
                    }
                    expected_offset = self
                        .reapi_uploads
                        .get(&resource_name)
                        .map_or(0, |s| s.data.len());
                } else if resource_name != req.resource_name {
                    return grpc_error(
                        GRPC_INVALID_ARGUMENT,
                        "mismatched resource_name across ByteStream frames",
                    );
                }
            }
            if resource_name.is_empty() {
                return grpc_error(GRPC_INVALID_ARGUMENT, "missing resource_name");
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

        let Some((instance, digest, zstd_compressed)) =
            parse_bytestream_write_resource(&resource_name)
        else {
            self.reapi_uploads.remove(&resource_name);
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid write resource_name");
        };
        let Some(domain_key) = self.resolve_reapi_instance(&instance) else {
            self.reapi_uploads.remove(&resource_name);
            return grpc_error(GRPC_NOT_FOUND, "unknown instance_name");
        };
        let max_pack_u64 = self.max_pack as u64;
        if digest.size > max_pack_u64 {
            self.reapi_uploads.remove(&resource_name);
            return grpc_error(
                GRPC_INVALID_ARGUMENT,
                "blob size exceeds maximum allowed payload",
            );
        }

        let uploaded = self
            .reapi_uploads
            .get(&resource_name)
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
        let write_result = {
            let state = self.reapi_state_mut(domain_key.as_deref());
            reapi::write_blob(state, &digest, &raw).map(|next_state| {
                *state = next_state;
            })
        };
        match write_result {
            Ok(()) => {
                if let Some(sess) = self.reapi_uploads.remove(&resource_name) {
                    *restored_upload_out = Some((resource_name, sess));
                }
                grpc_ok(&WriteResponse { committed_size })
            }
            Err(err) => grpc_from_reapi_err(err),
        }
    }

    fn handle_bytestream_query_write_status(&self, frame: &[u8]) -> Response<Body> {
        let Ok(req) = QueryWriteStatusRequest::decode(frame) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "invalid QueryWriteStatusRequest");
        };
        if let Some(session) = self.reapi_uploads.get(&req.resource_name) {
            return grpc_ok(&QueryWriteStatusResponse {
                committed_size: i64::try_from(session.data.len()).unwrap_or(i64::MAX),
                complete: false,
            });
        }
        if let Some((instance, digest, _)) = parse_bytestream_write_resource(&req.resource_name)
            && let Some(domain_key) = self.resolve_reapi_instance(&instance)
            && let Some(state) = self.reapi_state_ref(domain_key.as_deref())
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

    use super::*;

    fn grpc_status_of(resp: &Response<Body>) -> Option<&str> {
        resp.headers().get("grpc-status")?.to_str().ok()
    }

    #[test]
    fn bytestream_read_negative_read_limit_returns_invalid_argument() {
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
        let encoded = req.encode_to_vec();
        let resp = reg.handle_bytestream_read(&encoded);
        assert_eq!(grpc_status_of(&resp), Some("3"));
    }

    #[test]
    fn bytestream_write_multiframe_malformed_later_frame_leaves_no_partial_state() {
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
        let resp = reg.handle_bytestream_write(
            &[frame0.as_slice(), bad_proto_frame.as_slice()],
            1000,
            &mut restored,
        );
        assert_eq!(grpc_status_of(&resp), Some("3"));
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
        let resp = reg.handle_bytestream_write(
            &[frame0.as_slice(), bad_offset_frame.as_slice()],
            1000,
            &mut restored,
        );
        assert_eq!(grpc_status_of(&resp), Some("3"));
        assert!(!reg.reapi_uploads.contains_key(&resource));

        // Case 3: commit frame 0 in a valid single-frame call, then send a 2-frame
        // continuation where frame 1 is invalid -> existing 5-byte session remains untouched.
        let resp = reg.handle_bytestream_write(&[frame0.as_slice()], 1000, &mut restored);
        assert_eq!(grpc_status_of(&resp), Some("0"));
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
        let resp = reg.handle_bytestream_write(
            &[cont0.as_slice(), cont1_bad.as_slice()],
            1001,
            &mut restored,
        );
        assert_eq!(grpc_status_of(&resp), Some("3"));
        assert_eq!(
            reg.reapi_uploads.get(&resource).map(|s| s.data.as_slice()),
            Some(b"abcde".as_slice()),
            "existing session must remain at 5 bytes after rejected multi-frame continuation"
        );
    }
}
