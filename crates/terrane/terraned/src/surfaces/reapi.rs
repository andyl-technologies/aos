//! Zero-hydration REAPI v2 JSON capabilities and gRPC/protobuf surface adapter
//! for `terraned`.
//!
//! Handles `Capabilities/GetCapabilities`, `ContentAddressableStorage`
//! (`FindMissingBlobs`, `BatchReadBlobs`, `BatchUpdateBlobs`), `ActionCache`
//! (`GetActionResult`, `UpdateActionResult`), and `google.bytestream.ByteStream`
//! (`Read`, `Write`, `QueryWriteStatus`) over standard 5-byte gRPC framing.
//!
//! Eliminates all per-request `state.to_store()` cloning and in-RAM CAS/AC
//! maps: every read operates strictly under shared `state.read().await` locks
//! with ranged/streaming pack fetches, and every write streams new blobs
//! through `StreamingPackWriter` and publishes exact WAL deltas directly.

use std::collections::BTreeSet;
use std::io::Read as _;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use bytes::Bytes;
use futures_util::{StreamExt as _, stream};
use http_body::Frame;
use http_body_util::{BodyExt as _, Full, StreamBody};
use prost::Message as _;
use serde_json::json;
use terrane_authz::Verb;
use terrane_catalog::{EntryKind, WalEntry};
use terrane_core::base::ContentRef;
use terrane_core::ident::blake3_hash;
use terrane_format::domain::Domain;
use terrane_surfaces::reapi::{
    self, BlobDigest, Capabilities, Compressor, DEFAULT_MAX_TREE_DEPTH, DigestAlg,
    REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE, action_key, action_result_content_id,
    cas_blob_content_id, decode_reapi_action_meta, decode_reapi_blob_meta, digest_of, empty_digest,
    encode_reapi_action_meta, encode_reapi_blob_meta,
};

fn valid_digest(d: &BlobDigest) -> bool {
    d.hash.len() == 64
        && d.hash
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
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

use crate::service::TerranedService;

use super::auth::{
    AuthCheckError, SurfaceAuthContext, auth_error_http_for_policy, check_auth, set_header,
    status_response,
};
use super::staging::ReapiUploadSession;
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, SurfaceExposurePolicy, SurfaceId, SurfaceWriter,
    persistence_failure_response, record_auth_error_metric,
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

/// Payload threshold above which zstd encode/decode is offloaded via `spawn_blocking`.
const SPAWN_BLOCKING_ZSTD_THRESHOLD: usize = 64 * 1024;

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

struct ReapiParseFailure {
    resolved_domain: Option<Domain>,
    code: i32,
    message: &'static str,
}

fn resolve_reapi_instance(
    default_instance_name: &[u8],
    default_domain: &Domain,
    instance_name: &str,
) -> Option<Domain> {
    if instance_name.as_bytes() == default_instance_name {
        return Some(default_domain.clone());
    }
    if instance_name == "public" {
        return Some(Domain::Public);
    }
    if let Some(priv_name) = instance_name.strip_prefix("private/")
        && let Ok(domain) = Domain::private_from_str(priv_name)
    {
        return Some(domain);
    }
    None
}

fn parse_reapi_call(
    default_instance_name: &[u8],
    default_domain: &Domain,
    raw_path: &str,
    body: &[u8],
) -> Result<(ParsedReapiCall, Domain), ReapiParseFailure> {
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
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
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
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
            Ok((ParsedReapiCall::FindMissingBlobs(req), resolved))
        }
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs" => {
            let req = BatchReadBlobsRequest::decode(frames[0])
                .map_err(|_| fail(None, GRPC_INVALID_ARGUMENT, "invalid BatchReadBlobsRequest"))?;
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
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
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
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
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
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
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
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
            let resolved = resolve_reapi_instance(default_instance_name, default_domain, &instance)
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
        "/google.bytestream.ByteStream/Write" => {
            parse_bytestream_write_frames(default_instance_name, default_domain, &frames)
        }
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
            let resolved = resolve_reapi_instance(default_instance_name, default_domain, &instance)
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
    default_instance_name: &[u8],
    default_domain: &Domain,
    frames: &[&[u8]],
) -> Result<(ParsedReapiCall, Domain), ReapiParseFailure> {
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
            && let Some(resolved) =
                resolve_reapi_instance(default_instance_name, default_domain, &instance)
        {
            first_resolved_domain = Some(resolved);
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

    let (instance, digest, zstd_compressed) = parse_bytestream_write_resource(&resource_name)
        .ok_or_else(|| fail(None, GRPC_INVALID_ARGUMENT, "invalid write resource_name"))?;
    let resolved = resolve_reapi_instance(default_instance_name, default_domain, &instance)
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

#[allow(clippy::too_many_arguments)]
async fn authorize_reapi_call(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    required_verb: Verb,
    method: &Method,
    raw_target: &str,
    headers: &HeaderMap,
    body: &[u8],
    precomputed_body_hash: Option<[u8; 32]>,
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> Result<Option<SurfaceWriter>, Box<Response<Body>>> {
    // Before checking recalls on an unloaded private domain, verify the caller
    // cryptographically against global recalls first so unauthorized probes
    // never trigger backing-store I/O; then load the domain metadata (including
    // domain recalls) if it has persisted objects!
    if matches!(policy.domain, Domain::Private(_)) {
        let needs_load = {
            let state = service.inner.state.read().await;
            !state.known_domains.contains(&policy.domain)
                && state.gateway.store.get_shelf(&policy.domain).is_none()
        };
        if needs_load {
            let pre_ok = if preverified_writer.is_some()
                && preverified_domain
                    .as_ref()
                    .is_none_or(|d| d == &policy.domain)
            {
                policy.enabled && (required_verb != Verb::Commit || policy.writable)
            } else {
                let global_recalls = {
                    let state = service.inner.state.read().await;
                    state.global_recalls.clone()
                };
                super::preverify_surface_auth(
                    SurfaceId::Reapi,
                    policy,
                    required_verb,
                    method,
                    raw_target,
                    headers,
                    body,
                    precomputed_body_hash,
                    &service.inner.config.issuers,
                    &service.inner.replay,
                    &global_recalls,
                    now,
                )
            };
            if pre_ok && let Err(err) = service.ensure_domain_loaded(&policy.domain).await {
                tracing::warn!(error = %err, "lazy load of private REAPI domain failed");
            }
        }
    }

    let active_recalls = {
        let state = service.inner.state.read().await;
        state.active_recalls_for(&policy.domain, &service.inner.config)
    };
    let auth = SurfaceAuthContext {
        issuers: &service.inner.config.issuers,
        replay: &service.inner.replay,
        active_recalls: &active_recalls,
        now,
        nonce,
        precomputed_body_hash,
        preverified_writer,
        preverified_domain,
    };
    let mut writer_out = None;
    if let Err(err) = check_auth(
        SurfaceId::Reapi,
        policy,
        required_verb,
        method,
        raw_target,
        headers,
        body,
        &auth,
        &mut writer_out,
    ) {
        record_auth_error_metric(service, err);
        if policy.hide_existence {
            return Err(Box::new(grpc_error(GRPC_NOT_FOUND, "not found")));
        }
        let (code, msg) = match err {
            AuthCheckError::Unauthenticated | AuthCheckError::ReplayRejected => {
                (GRPC_UNAUTHENTICATED, "unauthenticated")
            }
            AuthCheckError::Forbidden => (GRPC_PERMISSION_DENIED, "permission denied"),
        };
        return Err(Box::new(grpc_error(code, msg)));
    }
    Ok(writer_out)
}

async fn lookup_cas_blob_ref(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    digest: &BlobDigest,
    now: u64,
) -> Option<ContentRef> {
    if !valid_digest(digest) {
        return None;
    }
    let key = action_key(digest);
    let (rec, _) = service
        .lookup_surface_record(domain, policy, REAPI_CAS_NAMESPACE, &key, now)
        .await?;
    decode_reapi_blob_meta(&rec.val.metadata)
}

async fn read_cas_blob_bytes(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    digest: &BlobDigest,
    now: u64,
) -> Option<Vec<u8>> {
    if !valid_digest(digest) {
        return None;
    }
    if *digest == empty_digest(digest.alg) {
        return Some(Vec::new());
    }
    let cref = lookup_cas_blob_ref(service, domain, policy, digest, now).await?;
    let bytes = service
        .read_content_bytes_on_demand(domain, &cref)
        .await
        .ok()??;
    if bytes.len() as u64 != digest.size {
        return None;
    }
    Some(bytes)
}

async fn has_cas_blob(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    digest: &BlobDigest,
    now: u64,
) -> bool {
    if !valid_digest(digest) {
        return false;
    }
    if *digest == empty_digest(digest.alg) {
        return true;
    }
    lookup_cas_blob_ref(service, domain, policy, digest, now)
        .await
        .is_some()
}

/// Fail-closed transitive output verification for an `ActionResult` directly
/// against `ns = "reapi-cas"` on demand (zero `state.to_store()` cloning!).
async fn verify_action_result_outputs_on_demand(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    alg: DigestAlg,
    raw_ar: &[u8],
    now: u64,
) -> Result<(), (i32, String)> {
    let result = ActionResult::decode(raw_ar).map_err(|_| {
        (
            GRPC_INVALID_ARGUMENT,
            "invalid or corrupt action result output digests".to_owned(),
        )
    })?;

    let mut direct_blobs: Vec<BlobDigest> = Vec::new();
    let mut dir_queue: Vec<(BlobDigest, usize)> = Vec::new();

    for file in &result.output_files {
        if let Some(d) = &file.digest {
            let bd = d.clone().into_blob(alg).ok_or_else(|| {
                (
                    GRPC_INVALID_ARGUMENT,
                    "invalid or corrupt action result output digests".to_owned(),
                )
            })?;
            direct_blobs.push(bd);
        }
    }
    if let Some(d) = &result.stdout_digest {
        let bd = d.clone().into_blob(alg).ok_or_else(|| {
            (
                GRPC_INVALID_ARGUMENT,
                "invalid or corrupt action result output digests".to_owned(),
            )
        })?;
        direct_blobs.push(bd);
    }
    if let Some(d) = &result.stderr_digest {
        let bd = d.clone().into_blob(alg).ok_or_else(|| {
            (
                GRPC_INVALID_ARGUMENT,
                "invalid or corrupt action result output digests".to_owned(),
            )
        })?;
        direct_blobs.push(bd);
    }

    for out_dir in &result.output_directories {
        if let Some(td) = &out_dir.tree_digest {
            let tree_blob = td.clone().into_blob(alg).ok_or_else(|| {
                (
                    GRPC_INVALID_ARGUMENT,
                    "invalid or corrupt action result output digests".to_owned(),
                )
            })?;
            let Some(raw_tree) =
                read_cas_blob_bytes(service, domain, policy, &tree_blob, now).await
            else {
                return Err((
                    GRPC_FAILED_PRECONDITION,
                    "action result references missing CAS Tree blob".to_owned(),
                ));
            };
            let parsed_tree = Tree::decode(raw_tree.as_slice()).map_err(|_| {
                (
                    GRPC_INVALID_ARGUMENT,
                    "invalid or corrupt action result Tree protobuf".to_owned(),
                )
            })?;
            for dir in parsed_tree.root.iter().chain(parsed_tree.children.iter()) {
                for file in &dir.files {
                    let d = file.digest.as_ref().ok_or_else(|| {
                        (
                            GRPC_INVALID_ARGUMENT,
                            "invalid or corrupt action result output digests".to_owned(),
                        )
                    })?;
                    direct_blobs.push(d.clone().into_blob(alg).ok_or_else(|| {
                        (
                            GRPC_INVALID_ARGUMENT,
                            "invalid or corrupt action result output digests".to_owned(),
                        )
                    })?);
                }
                for sub in &dir.directories {
                    let d = sub.digest.as_ref().ok_or_else(|| {
                        (
                            GRPC_INVALID_ARGUMENT,
                            "invalid or corrupt action result output digests".to_owned(),
                        )
                    })?;
                    let sub_bd = d.clone().into_blob(alg).ok_or_else(|| {
                        (
                            GRPC_INVALID_ARGUMENT,
                            "invalid or corrupt action result output digests".to_owned(),
                        )
                    })?;
                    dir_queue.push((sub_bd, 0));
                }
            }
        }
        if let Some(rd) = &out_dir.root_directory_digest {
            let root_bd = rd.clone().into_blob(alg).ok_or_else(|| {
                (
                    GRPC_INVALID_ARGUMENT,
                    "invalid or corrupt action result output digests".to_owned(),
                )
            })?;
            dir_queue.push((root_bd, 0));
        }
    }

    // Check all direct blobs first.
    let mut missing_direct = 0usize;
    for bd in &direct_blobs {
        if !has_cas_blob(service, domain, policy, bd, now).await {
            missing_direct += 1;
        }
    }
    if missing_direct > 0 {
        return Err((
            GRPC_FAILED_PRECONDITION,
            format!("action result references {missing_direct} missing CAS output blob(s)"),
        ));
    }

    // Transitively expand output directories with depth limit & diamond DAG dedup.
    let mut seen_dirs: BTreeSet<[u8; 32]> = BTreeSet::new();
    while let Some((dir_digest, depth)) = dir_queue.pop() {
        if depth > DEFAULT_MAX_TREE_DEPTH {
            return Err((
                GRPC_FAILED_PRECONDITION,
                "action result output directory exceeds max nesting depth".to_owned(),
            ));
        }
        let Some(raw_dir) = read_cas_blob_bytes(service, domain, policy, &dir_digest, now).await
        else {
            return Err((
                GRPC_FAILED_PRECONDITION,
                "action result references missing or incomplete transitive CAS output directory/blob"
                    .to_owned(),
            ));
        };
        let dir_hash = blake3_hash(&raw_dir);
        if !seen_dirs.insert(dir_hash) {
            continue;
        }
        let Some((files, subdirs)) = reapi::parse_directory_proto(alg, &raw_dir) else {
            return Err((
                GRPC_FAILED_PRECONDITION,
                "action result references corrupt CAS output directory".to_owned(),
            ));
        };
        for file_digest in files {
            if !has_cas_blob(service, domain, policy, &file_digest, now).await {
                return Err((
                    GRPC_FAILED_PRECONDITION,
                    "action result references missing or incomplete transitive CAS output directory/blob"
                        .to_owned(),
                ));
            }
        }
        for sub_digest in subdirs {
            dir_queue.push((sub_digest, depth + 1));
        }
    }

    Ok(())
}

/// Serves the JSON capabilities discovery endpoint `/reapi/v2/capabilities`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_reapi_capabilities_json(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    raw_target: &str,
    headers: &HeaderMap,
    body: &[u8],
    precomputed_body_hash: Option<[u8; 32]>,
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> Response<Body> {
    let (active_recalls, reapi_config) = {
        let state = service.inner.state.read().await;
        (
            state.active_recalls_for(&policy.domain, &service.inner.config),
            state.surfaces.reapi_config.clone(),
        )
    };
    let auth = SurfaceAuthContext {
        issuers: &service.inner.config.issuers,
        replay: &service.inner.replay,
        active_recalls: &active_recalls,
        now,
        nonce,
        precomputed_body_hash,
        preverified_writer,
        preverified_domain,
    };
    let mut unused_writer = None;
    if let Err(err) = check_auth(
        SurfaceId::Reapi,
        policy,
        Verb::Read,
        method,
        raw_target,
        headers,
        body,
        &auth,
        &mut unused_writer,
    ) {
        record_auth_error_metric(service, err);
        return auth_error_http_for_policy(err, policy);
    }
    if *method != Method::GET {
        return status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "application/json",
            Vec::new(),
        );
    }
    let caps = Capabilities {
        instance_name: reapi_config.instance_name,
        digest_functions: DigestAlg::ALL.to_vec(),
        supported_compressors: vec![Compressor::Identity, Compressor::Zstd],
        action_cache_update_enabled: reapi_config.action_cache_update_enabled,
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
///
/// Returns `(response, resolved_domain)` so the caller attaches
/// `Cache-Control: private, no-store` whenever `resolved_domain` is private.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_reapi_grpc(
    service: &TerranedService,
    method: &Method,
    raw_target: &str,
    raw_path: &str,
    headers: &HeaderMap,
    body: &[u8],
    precomputed_body_hash: Option<[u8; 32]>,
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> (Response<Body>, Domain) {
    let (reapi_config, default_policy, max_pack, reapi_age) = {
        let state = service.inner.state.read().await;
        (
            state.surfaces.reapi_config.clone(),
            state.surfaces.reapi_policy.clone(),
            state.surfaces.max_pack,
            state.surfaces.effective_staging_age(SurfaceId::Reapi),
        )
    };

    let required_verb = match raw_path {
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
        | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
        | "/google.bytestream.ByteStream/Write" => Verb::Commit,
        _ => Verb::Read,
    };

    if *method != Method::POST {
        let target_domain = default_policy.domain.clone();
        let eff_policy = {
            let state = service.inner.state.read().await;
            state.surfaces.effective_reapi_policy(&target_domain)
        };
        if let Err(resp) = authorize_reapi_call(
            service,
            &eff_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            precomputed_body_hash,
            now,
            nonce,
            preverified_writer,
            preverified_domain,
        )
        .await
        {
            return (*resp, target_domain);
        }
        return (
            status_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "application/grpc",
                Vec::new(),
            ),
            target_domain,
        );
    }

    let (parsed_call, target_domain) = match parse_reapi_call(
        &reapi_config.instance_name,
        &default_policy.domain,
        raw_path,
        body,
    ) {
        Ok(parsed) => parsed,
        Err(failure) => {
            let target_domain = failure
                .resolved_domain
                .unwrap_or_else(|| default_policy.domain.clone());
            let eff_policy = {
                let state = service.inner.state.read().await;
                state.surfaces.effective_reapi_policy(&target_domain)
            };
            if let Err(resp) = authorize_reapi_call(
                service,
                &eff_policy,
                required_verb,
                method,
                raw_target,
                headers,
                body,
                precomputed_body_hash,
                now,
                nonce,
                preverified_writer,
                preverified_domain,
            )
            .await
            {
                return (*resp, target_domain);
            }
            return (grpc_error(failure.code, failure.message), target_domain);
        }
    };

    let eff_policy = {
        let state = service.inner.state.read().await;
        state.surfaces.effective_reapi_policy(&target_domain)
    };
    if let Err(resp) = authorize_reapi_call(
        service,
        &eff_policy,
        required_verb,
        method,
        raw_target,
        headers,
        body,
        precomputed_body_hash,
        now,
        nonce,
        preverified_writer,
        preverified_domain,
    )
    .await
    {
        return (*resp, target_domain);
    }

    let resp = match parsed_call {
        ParsedReapiCall::GetCapabilities(req) => {
            let mut cfg = reapi_config;
            cfg.instance_name = req.instance_name.into_bytes();
            let caps = reapi::capabilities(&cfg);
            let msg = ServerCapabilities::from_domain(&caps, REAPI_MAX_BATCH_BYTES);
            grpc_ok(&msg)
        }
        ParsedReapiCall::FindMissingBlobs(req) => {
            handle_find_missing_blobs(service, &target_domain, &eff_policy, req, now).await
        }
        ParsedReapiCall::BatchReadBlobs(req) => {
            handle_batch_read_blobs(service, &target_domain, &eff_policy, req, now).await
        }
        ParsedReapiCall::BatchUpdateBlobs(req) => {
            handle_batch_update_blobs(service, &target_domain, req, max_pack, now).await
        }
        ParsedReapiCall::GetActionResult(req) => {
            handle_get_action_result(service, &target_domain, &eff_policy, req, now).await
        }
        ParsedReapiCall::UpdateActionResult {
            req,
            raw_action_result,
        } => {
            handle_update_action_result(
                service,
                &target_domain,
                &eff_policy,
                &reapi_config,
                *req,
                raw_action_result,
                now,
            )
            .await
        }
        ParsedReapiCall::ByteStreamRead {
            req,
            digest,
            zstd_compressed,
        } => {
            handle_bytestream_read(
                service,
                &target_domain,
                &eff_policy,
                req,
                digest,
                zstd_compressed,
                now,
            )
            .await
        }
        ParsedReapiCall::ByteStreamWrite {
            decoded_reqs,
            resource_name,
            digest,
            zstd_compressed,
        } => {
            handle_bytestream_write(
                service,
                &target_domain,
                decoded_reqs,
                resource_name,
                digest,
                zstd_compressed,
                max_pack,
                reapi_age,
                now,
            )
            .await
        }
        ParsedReapiCall::ByteStreamQueryWriteStatus { req, digest } => {
            handle_bytestream_query_write_status(
                service,
                &target_domain,
                &eff_policy,
                req,
                digest,
                reapi_age,
                now,
            )
            .await
        }
    };
    (resp, target_domain)
}

async fn handle_find_missing_blobs(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: FindMissingBlobsRequest,
    now: u64,
) -> Response<Body> {
    let Some(alg) = digest_alg_from_proto(req.digest_function) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
    };
    let mut missing = Vec::new();
    for d in req.blob_digests {
        let Some(blob) = d.into_blob(alg) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "negative digest size");
        };
        if !has_cas_blob(service, domain, policy, &blob, now).await {
            missing.push(ProtoDigest::from_blob(&blob));
        }
    }
    grpc_ok(&FindMissingBlobsResponse {
        missing_blob_digests: missing,
    })
}

async fn handle_batch_read_blobs(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: BatchReadBlobsRequest,
    now: u64,
) -> Response<Body> {
    let Some(alg) = digest_alg_from_proto(req.digest_function) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
    };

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
        match read_cas_blob_bytes(service, domain, policy, &blob, now).await {
            Some(raw) => {
                let raw_len = raw.len() as u64;
                let (data, compressor) = if prefer_zstd {
                    let encoded = if raw.len() >= SPAWN_BLOCKING_ZSTD_THRESHOLD {
                        tokio::task::spawn_blocking(move || {
                            zstd::stream::encode_all(raw.as_slice(), 3).map_err(|_| raw)
                        })
                        .await
                        .unwrap_or(Err(Vec::new()))
                    } else {
                        zstd::stream::encode_all(raw.as_slice(), 3).map_err(|_| raw)
                    };
                    match encoded {
                        Ok(comp) => (comp, COMPRESSOR_ZSTD),
                        Err(orig) => (orig, COMPRESSOR_IDENTITY),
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

async fn zstd_decompress_bounded(
    data: Vec<u8>,
    expected_size: u64,
    remaining_budget: usize,
) -> Option<Vec<u8>> {
    let work = move || {
        let decoder = zstd::stream::read::Decoder::new(data.as_slice()).ok()?;
        let capped_size = expected_size.min(remaining_budget as u64);
        let limit = capped_size.saturating_add(1);
        let mut out = Vec::new();
        decoder.take(limit).read_to_end(&mut out).ok()?;
        if out.len() as u64 != expected_size || out.len() > remaining_budget {
            return None;
        }
        Some(out)
    };
    if expected_size as usize >= SPAWN_BLOCKING_ZSTD_THRESHOLD {
        tokio::task::spawn_blocking(work).await.ok().flatten()
    } else {
        work()
    }
}

async fn handle_batch_update_blobs(
    service: &TerranedService,
    domain: &Domain,
    req: BatchUpdateBlobsRequest,
    max_pack: usize,
    now: u64,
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
    let batch_budget = usize::try_from(REAPI_MAX_BATCH_BYTES)
        .unwrap_or(usize::MAX)
        .min(max_pack);
    let batch_budget_u64 = batch_budget as u64;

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

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Reapi, domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
    let mut wal_entries: Vec<WalEntry> = Vec::new();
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
                let Some(decoded) =
                    zstd_decompress_bounded(entry.data, blob_digest.size, remaining_budget).await
                else {
                    responses.push(BatchUpdateBlobsResponseEntry {
                        digest: proto_d,
                        status: Some(ProtoStatus::error(
                            GRPC_INVALID_ARGUMENT,
                            "zstd decompression failed or size mismatch",
                        )),
                    });
                    continue;
                };
                decoded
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

        if !valid_digest(&blob_digest) {
            responses.push(BatchUpdateBlobsResponseEntry {
                digest: proto_d,
                status: Some(ProtoStatus::error(
                    GRPC_INVALID_ARGUMENT,
                    reapi::ReapiError::InvalidDigest.to_string(),
                )),
            });
            continue;
        }
        if digest_of(blob_digest.alg, &raw) != blob_digest {
            responses.push(BatchUpdateBlobsResponseEntry {
                digest: proto_d,
                status: Some(ProtoStatus::error(
                    GRPC_INVALID_ARGUMENT,
                    reapi::ReapiError::DigestMismatch.to_string(),
                )),
            });
            continue;
        }

        let Ok((cref, _)) = pack_writer
            .write_content_stream(std::io::Cursor::new(&raw))
            .await
        else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        let Some(meta) = encode_reapi_blob_meta(&cref) else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        wal_entries.push(WalEntry {
            ns: REAPI_CAS_NAMESPACE.to_vec(),
            key: action_key(&blob_digest),
            content_id: cas_blob_content_id(&raw),
            metadata: meta,
            attested_at: now,
            kind: EntryKind::Live,
        });
        responses.push(BatchUpdateBlobsResponseEntry {
            digest: proto_d,
            status: Some(ProtoStatus::ok()),
        });
    }

    if !wal_entries.is_empty() {
        let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        if service
            .publish_surface_delta(domain, &bundle, &writer, wal_entries, uploaded_packs, now)
            .await
            .is_err()
        {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        }
    }
    grpc_ok(&BatchUpdateBlobsResponse { responses })
}

async fn handle_get_action_result(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: GetActionResultRequest,
    now: u64,
) -> Response<Body> {
    let Some(alg) = digest_alg_from_proto(req.digest_function) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
    };
    let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
    };
    if !valid_digest(&action) {
        return grpc_error(GRPC_NOT_FOUND, "action result not found");
    }
    let key = action_key(&action);
    let Some((rec, _)) = service
        .lookup_surface_record(domain, policy, REAPI_AC_NAMESPACE, &key, now)
        .await
    else {
        return grpc_error(GRPC_NOT_FOUND, "action result not found");
    };
    let Some(cref) = decode_reapi_action_meta(&rec.val.metadata) else {
        return grpc_error(GRPC_NOT_FOUND, "action result not found");
    };
    let Ok(Some(raw_ar)) = service.read_content_bytes_on_demand(domain, &cref).await else {
        return grpc_error(GRPC_NOT_FOUND, "action result not found");
    };
    if verify_action_result_outputs_on_demand(service, domain, policy, alg, &raw_ar, now)
        .await
        .is_err()
    {
        return grpc_error(GRPC_NOT_FOUND, "action result not found");
    }
    grpc_ok_raw(&raw_ar)
}

#[allow(clippy::too_many_arguments)]
async fn handle_update_action_result(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    reapi_config: &reapi::Config,
    req: UpdateActionResultRequest,
    raw_action_result: Option<Vec<u8>>,
    now: u64,
) -> Response<Body> {
    let Some(alg) = digest_alg_from_proto(req.digest_function) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
    };
    let Some(action) = req.action_digest.and_then(|d| d.into_blob(alg)) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid action_digest");
    };
    if !reapi_config.action_cache_update_enabled {
        return grpc_error(GRPC_PERMISSION_DENIED, "action cache updates are disabled");
    }
    if !valid_digest(&action) {
        return grpc_error(GRPC_INVALID_ARGUMENT, "invalid action digest");
    }
    let action_result = req.action_result.unwrap_or_default();
    let encoded_ar = raw_action_result.unwrap_or_else(|| action_result.encode_to_vec());

    if let Err((code, msg)) =
        verify_action_result_outputs_on_demand(service, domain, policy, alg, &encoded_ar, now).await
    {
        return grpc_error(code, &msg);
    }

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Reapi, domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
    let Ok((cref, _)) = pack_writer
        .write_content_stream(std::io::Cursor::new(&encoded_ar))
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let Some(meta) = encode_reapi_action_meta(&cref) else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let entry = WalEntry {
        ns: REAPI_AC_NAMESPACE.to_vec(),
        key: action_key(&action),
        content_id: action_result_content_id(&encoded_ar),
        metadata: meta,
        attested_at: now,
        kind: EntryKind::Live,
    };
    let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    if service
        .publish_surface_delta(domain, &bundle, &writer, vec![entry], uploaded_packs, now)
        .await
        .is_err()
    {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    }
    grpc_ok_raw(&encoded_ar)
}

async fn handle_bytestream_read(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: ReadRequest,
    digest: BlobDigest,
    zstd_compressed: bool,
    now: u64,
) -> Response<Body> {
    let Ok(offset) = u64::try_from(req.read_offset) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_offset");
    };
    if req.read_limit < 0 {
        return grpc_error(GRPC_INVALID_ARGUMENT, "negative read_limit");
    }
    if !valid_digest(&digest) {
        return grpc_error(GRPC_NOT_FOUND, "blob not found");
    }

    // Stream uncompressed blobs directly chunk-by-chunk from `read_content_stream_on_demand`
    // into 5-byte-framed gRPC `ReadResponse` DATA frames with trailing `grpc-status: 0`.
    if !zstd_compressed {
        if digest == empty_digest(digest.alg) {
            if offset > 0 {
                return grpc_error(GRPC_INVALID_ARGUMENT, "read_offset past end");
            }
            return grpc_ok_framed(encode_grpc_frame(&ReadResponse { data: Vec::new() }));
        }
        let Some(cref) = lookup_cas_blob_ref(service, domain, policy, &digest, now).await else {
            return grpc_error(GRPC_NOT_FOUND, "blob not found");
        };
        let Ok(Some((total_len, raw_stream))) =
            service.read_content_stream_on_demand(domain, &cref).await
        else {
            return grpc_error(GRPC_NOT_FOUND, "blob not found");
        };
        if total_len != digest.size {
            return grpc_error(GRPC_NOT_FOUND, "blob not found");
        }
        if offset > total_len {
            return grpc_error(GRPC_INVALID_ARGUMENT, "read_offset past end");
        }
        let remaining_limit = if req.read_limit > 0 {
            u64::try_from(req.read_limit)
                .unwrap_or(u64::MAX)
                .min(total_len.saturating_sub(offset))
        } else {
            total_len.saturating_sub(offset)
        };
        if remaining_limit == 0 {
            return grpc_ok_framed(encode_grpc_frame(&ReadResponse { data: Vec::new() }));
        }

        let frame_stream = stream::unfold(
            (raw_stream, offset, remaining_limit, Vec::<u8>::new(), false),
            |(mut raw_stream, mut skip, mut rem, mut pending, done)| async move {
                if done {
                    return None;
                }
                while pending.len() < BYTESTREAM_READ_CHUNK_SIZE && rem > 0 {
                    match raw_stream.next().await {
                        Some(Ok(chunk)) => {
                            let mut slice = chunk.as_ref();
                            if skip > 0 {
                                let drop_n =
                                    usize::try_from(skip).unwrap_or(usize::MAX).min(slice.len());
                                slice = &slice[drop_n..];
                                skip = skip.saturating_sub(drop_n as u64);
                            }
                            if slice.is_empty() {
                                continue;
                            }
                            let take_n =
                                usize::try_from(rem).unwrap_or(usize::MAX).min(slice.len());
                            pending.extend_from_slice(&slice[..take_n]);
                            rem = rem.saturating_sub(take_n as u64);
                        }
                        Some(Err(err)) => {
                            return Some((Err(err), (raw_stream, 0, 0, Vec::new(), true)));
                        }
                        None => break,
                    }
                }
                if pending.is_empty() {
                    return None;
                }
                let emit_len = pending.len().min(BYTESTREAM_READ_CHUNK_SIZE);
                let tail = pending.split_off(emit_len);
                let framed = encode_grpc_frame(&ReadResponse { data: pending });
                let next_done = rem == 0 && tail.is_empty();
                Some((
                    Ok(Frame::data(Bytes::from(framed))),
                    (raw_stream, skip, rem, tail, next_done),
                ))
            },
        );
        return grpc_ok_stream(frame_stream);
    }

    // Zstd-compressed ByteStream read: fetch blob and offload compression.
    let Some(raw) = read_cas_blob_bytes(service, domain, policy, &digest, now).await else {
        return grpc_error(GRPC_NOT_FOUND, "blob not found");
    };
    let payload = if raw.len() >= SPAWN_BLOCKING_ZSTD_THRESHOLD {
        match tokio::task::spawn_blocking(move || zstd::stream::encode_all(raw.as_slice(), 3)).await
        {
            Ok(Ok(c)) => c,
            _ => return grpc_error(GRPC_INTERNAL, "zstd encode failed"),
        }
    } else {
        match zstd::stream::encode_all(raw.as_slice(), 3) {
            Ok(c) => c,
            Err(_) => return grpc_error(GRPC_INTERNAL, "zstd encode failed"),
        }
    };
    let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
    if offset_usize > payload.len() {
        return grpc_error(GRPC_INVALID_ARGUMENT, "read_offset past end");
    }
    let slice = if req.read_limit > 0 {
        let limit = usize::try_from(req.read_limit).unwrap_or(usize::MAX);
        let end = offset_usize.saturating_add(limit).min(payload.len());
        &payload[offset_usize..end]
    } else {
        &payload[offset_usize..]
    };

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
async fn handle_bytestream_write(
    service: &TerranedService,
    domain: &Domain,
    decoded_reqs: Vec<WriteRequest>,
    resource_name: String,
    digest: BlobDigest,
    zstd_compressed: bool,
    max_pack: usize,
    reapi_age: u64,
    now: u64,
) -> Response<Body> {
    let max_pack_u64 = max_pack as u64;
    if digest.size > max_pack_u64 {
        return grpc_error(
            GRPC_INVALID_ARGUMENT,
            "blob size exceeds maximum allowed payload",
        );
    }

    // Phase 1 & 2 under staging lock: validate EVERY frame before mutating!
    let finished_payload: Option<Vec<u8>> = {
        let mut staging = service.inner.staging.lock().await;
        staging.prune_expired(now, |_| reapi_age);
        staging.ensure_reapi_session_loaded(&resource_name);

        if !staging.reapi_uploads.contains_key(&resource_name)
            && staging.reapi_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE
        {
            return grpc_error(
                GRPC_RESOURCE_EXHAUSTED,
                "too many active ByteStream upload sessions",
            );
        }

        let mut finished = false;
        let mut expected_offset = staging
            .reapi_uploads
            .get(&resource_name)
            .map_or(0, |s| s.payload.len());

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
            if next_offset > max_pack {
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

        let new_payload = if !staging.reapi_uploads.contains_key(&resource_name) {
            Some(staging.new_payload("reapi", resource_name.as_bytes()))
        } else {
            None
        };
        if let Some(payload) = new_payload {
            staging.persist_reapi_meta(&resource_name, now);
            staging.reapi_uploads.insert(
                resource_name.clone(),
                ReapiUploadSession {
                    payload,
                    created_at: now,
                },
            );
        }
        let Some(session) = staging.reapi_uploads.get_mut(&resource_name) else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        for req in &decoded_reqs {
            if session.payload.append(&req.data).is_err() {
                return persistence_failure_response(SurfaceId::Reapi, domain);
            }
        }
        let committed_len = session.payload.len();
        if !finished {
            return grpc_ok(&WriteResponse {
                committed_size: i64::try_from(committed_len).unwrap_or(i64::MAX),
            });
        }
        let Ok(bytes) = session.payload.read_all() else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        Some(bytes)
    };

    let uploaded = finished_payload.unwrap_or_default();
    let raw = if zstd_compressed {
        let Some(decoded) = zstd_decompress_bounded(uploaded, digest.size, max_pack).await else {
            let mut staging = service.inner.staging.lock().await;
            if let Some(removed) = staging.reapi_uploads.remove(&resource_name) {
                removed.payload.cleanup_disk();
            }
            staging.remove_reapi_meta_disk(&resource_name);
            return grpc_error(GRPC_INVALID_ARGUMENT, "zstd decode failed or size mismatch");
        };
        decoded
    } else {
        uploaded
    };

    if !valid_digest(&digest) {
        let mut staging = service.inner.staging.lock().await;
        if let Some(removed) = staging.reapi_uploads.remove(&resource_name) {
            removed.payload.cleanup_disk();
        }
        staging.remove_reapi_meta_disk(&resource_name);
        return grpc_error(GRPC_INVALID_ARGUMENT, "invalid digest");
    }
    let raw_for_hash = raw.clone();
    let alg = digest.alg;
    let computed = if raw_for_hash.len() >= SPAWN_BLOCKING_ZSTD_THRESHOLD {
        tokio::task::spawn_blocking(move || digest_of(alg, &raw_for_hash))
            .await
            .unwrap_or_else(|_| digest_of(alg, &raw))
    } else {
        digest_of(alg, &raw_for_hash)
    };
    if computed != digest {
        let mut staging = service.inner.staging.lock().await;
        if let Some(removed) = staging.reapi_uploads.remove(&resource_name) {
            removed.payload.cleanup_disk();
        }
        staging.remove_reapi_meta_disk(&resource_name);
        return grpc_error(GRPC_INVALID_ARGUMENT, "digest mismatch");
    }

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Reapi, domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
    let Ok((cref, _)) = pack_writer
        .write_content_stream(std::io::Cursor::new(&raw))
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let Some(meta) = encode_reapi_blob_meta(&cref) else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let entry = WalEntry {
        ns: REAPI_CAS_NAMESPACE.to_vec(),
        key: action_key(&digest),
        content_id: cas_blob_content_id(&raw),
        metadata: meta,
        attested_at: now,
        kind: EntryKind::Live,
    };
    let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    if service
        .publish_surface_delta(domain, &bundle, &writer, vec![entry], uploaded_packs, now)
        .await
        .is_err()
    {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    }

    {
        let mut staging = service.inner.staging.lock().await;
        if let Some(removed) = staging.reapi_uploads.remove(&resource_name) {
            removed.payload.cleanup_disk();
        }
        staging.remove_reapi_meta_disk(&resource_name);
    }

    let committed_size = i64::try_from(raw.len()).unwrap_or(i64::MAX);
    grpc_ok(&WriteResponse { committed_size })
}

async fn handle_bytestream_query_write_status(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: QueryWriteStatusRequest,
    digest: BlobDigest,
    reapi_age: u64,
    now: u64,
) -> Response<Body> {
    {
        let mut staging = service.inner.staging.lock().await;
        staging.prune_expired(now, |_| reapi_age);
        staging.ensure_reapi_session_loaded(&req.resource_name);
        if let Some(session) = staging.reapi_uploads.get(&req.resource_name) {
            return grpc_ok(&QueryWriteStatusResponse {
                committed_size: i64::try_from(session.payload.len()).unwrap_or(i64::MAX),
                complete: false,
            });
        }
    }
    if has_cas_blob(service, domain, policy, &digest, now).await {
        return grpc_ok(&QueryWriteStatusResponse {
            committed_size: i64::try_from(digest.size).unwrap_or(i64::MAX),
            complete: true,
        });
    }
    grpc_error(GRPC_NOT_FOUND, "upload not found")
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
/// DATA payload(s) and attaching `grpc-status: 0` strictly as HTTP/2 trailers.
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

/// Builds a streaming gRPC-over-HTTP/2 `OK` response yielding DATA frames
/// on demand and attaching `grpc-status: 0` as trailing HTTP/2 headers.
fn grpc_ok_stream<S>(frame_stream: S) -> Response<Body>
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, terrane_store::error::StoreError>>
        + Send
        + 'static,
{
    let mut trailers = HeaderMap::new();
    if let Ok(status_val) = HeaderValue::from_str(&GRPC_OK.to_string()) {
        trailers.insert(HeaderName::from_static("grpc-status"), status_val);
    }
    let stream_body = StreamBody::new(frame_stream).with_trailers(async move {
        Some(Ok::<HeaderMap, terrane_store::error::StoreError>(trailers))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::new(stream_body))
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
    use std::sync::Arc;

    use ed25519_dalek::SigningKey;
    use terrane_authz::{Grant, Pattern, RootBlock, TokenBundle, issue_token_ed25519};
    use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
    use terrane_core::ident::{hex_encode, sha256_hash};
    use terrane_format::records::StoreRecord;
    use terrane_store::clock::{CounterNonceSource, ManualClock};
    use terrane_surfaces::reapi::digest_of;
    use terrane_surfaces::reapi_proto::{
        ActionResult, BatchUpdateBlobsRequestEntry, DIGEST_FUNCTION_SHA256, Directory,
        DirectoryNode, ExecutedActionMetadata, FileNode, OutputDirectory, OutputFile,
        OutputSymlink, ProtoTimestamp, Tree,
    };

    use super::*;
    use crate::service::TerranedConfig;

    const TEST_NOW: u64 = 1_700_000_000;

    fn make_reapi_service() -> (TerranedService, SurfaceExposurePolicy) {
        let issuer_key = SigningKey::from_bytes(&[0x51; 32]);
        let holder_key = SigningKey::from_bytes(&[0x52; 32]);
        let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
        let pat = Pattern::parse(b"**").unwrap_or_else(|| panic!("pat"));
        let exposure_token = issue_token_ed25519(
            &issuer_key,
            RootBlock {
                subject: b"reapi-unit-test".to_vec(),
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: pat,
                    verbs: vec![Verb::Read, Verb::Commit],
                }],
                expiry: TEST_NOW + 3600,
                holder: holder_key.verifying_key().to_bytes().to_vec(),
                claims: vec![(b"writer_id".to_vec(), b"surface-reapi".to_vec())],
            },
        )
        .unwrap_or_else(|e| panic!("issue token: {e}"));

        let store_bytes = StoreRecord::new([0x50; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store: {e}"));
        let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
        cfg.exposures = vec![Exposure {
            view: "heads/surface/reapi".to_owned(),
            surface: SurfaceKind::Reapi,
            endpoint: "127.0.0.1:0".to_owned(),
            reader: ReaderMode::Following,
            writer: Some(WriterMode::OnFsync),
            token_file: String::new(),
            retention: None,
            domain: Domain::Public,
            selector: None,
            freshness: None,
            quota_bytes: None,
        }];
        cfg.exposure_bundles.insert(
            SurfaceId::Reapi,
            TokenBundle {
                token: exposure_token,
                secret_key: holder_key.to_bytes().to_vec(),
            },
        );
        let svc = TerranedService::new(
            cfg,
            Arc::new(ManualClock::new(TEST_NOW, TEST_NOW)),
            Arc::new(CounterNonceSource::new([0x53; 8], 1)),
        )
        .unwrap_or_else(|e| panic!("new svc: {e}"));
        let policy = SurfaceExposurePolicy {
            enabled: true,
            domain: Domain::Public,
            public_read: true,
            writable: true,
            ..SurfaceExposurePolicy::default()
        };
        (svc, policy)
    }

    async fn seed_blob(svc: &TerranedService, data: &[u8]) -> BlobDigest {
        let bd = digest_of(DigestAlg::Sha256, data);
        let resp = handle_batch_update_blobs(
            svc,
            &Domain::Public,
            BatchUpdateBlobsRequest {
                instance_name: String::new(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(ProtoDigest::from_blob(&bd)),
                    data: data.to_vec(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            svc.max_pack(),
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
        bd
    }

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

    #[tokio::test]
    async fn bytestream_read_negative_read_limit_returns_invalid_argument() {
        let (svc, policy) = make_reapi_service();
        let blob = b"hello-reapi";
        let bd = seed_blob(&svc, blob).await;

        let resp = handle_bytestream_read(
            &svc,
            &Domain::Public,
            &policy,
            ReadRequest {
                resource_name: format!("blobs/{}/{}", String::from_utf8_lossy(&bd.hash), bd.size),
                read_offset: 0,
                read_limit: -5,
            },
            bd,
            false,
            TEST_NOW,
        )
        .await;
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("3"),
            "negative read_limit must return GRPC_INVALID_ARGUMENT (3)"
        );
    }

    #[tokio::test]
    async fn bytestream_write_multiframe_malformed_later_frame_leaves_no_partial_state() {
        let (svc, _policy) = make_reapi_service();
        let blob = b"part-one-and-part-two";
        let hash = hex_encode(&sha256_hash(blob));
        let resource = format!("uploads/u1/blobs/{hash}/{}", blob.len());

        let frame1 = WriteRequest {
            resource_name: resource.clone(),
            write_offset: 0,
            finish_write: false,
            data: b"part-one-".to_vec(),
        }
        .encode_to_vec();
        let bad_frame2 = WriteRequest {
            resource_name: String::new(),
            write_offset: 999,
            finish_write: true,
            data: b"and-part-two".to_vec(),
        }
        .encode_to_vec();

        let (parsed, _) = parse_bytestream_write_frames(
            b"",
            &Domain::Public,
            &[frame1.as_slice(), bad_frame2.as_slice()],
        )
        .unwrap_or_else(|e| panic!("parse frames: {}", e.message));
        let ParsedReapiCall::ByteStreamWrite {
            decoded_reqs,
            resource_name,
            digest,
            zstd_compressed,
        } = parsed
        else {
            panic!("expected ByteStreamWrite");
        };
        let resp = handle_bytestream_write(
            &svc,
            &Domain::Public,
            decoded_reqs,
            resource_name,
            digest,
            zstd_compressed,
            svc.max_pack(),
            3600,
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("3"));
        assert!(
            !svc.inner
                .staging
                .lock()
                .await
                .reapi_uploads
                .contains_key(&resource),
            "rejected multi-frame write must leave zero partial upload session state"
        );
    }

    #[tokio::test]
    async fn find_missing_blobs_on_unknown_private_domains_does_not_grow_state() {
        let (svc, policy) = make_reapi_service();
        let d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, b"probe"));

        for i in 0..50u32 {
            let dom = Domain::private_from_str(&format!("tenant-{i}"))
                .unwrap_or_else(|e| panic!("dom: {e}"));
            let resp = handle_find_missing_blobs(
                &svc,
                &dom,
                &policy,
                FindMissingBlobsRequest {
                    instance_name: format!("private/tenant-{i}"),
                    blob_digests: vec![d.clone()],
                    digest_function: DIGEST_FUNCTION_SHA256,
                },
                TEST_NOW,
            )
            .await;
            assert_eq!(grpc_status_of(resp).await.as_deref(), Some("0"));
        }
        let known_len = svc.with_state(|s| s.known_domains.len()).await;
        assert_eq!(
            known_len, 1,
            "read-only FindMissingBlobs on unknown private domains must not allocate domain entries"
        );
    }

    #[tokio::test]
    async fn batch_read_blobs_caps_cumulative_response_bytes_including_duplicates() {
        let (svc, policy) = make_reapi_service();
        let big = vec![0xABu8; 4 * 1024 * 1024];
        let bd = seed_blob(&svc, &big).await;
        let proto = ProtoDigest::from_blob(&bd);

        let resp = handle_batch_read_blobs(
            &svc,
            &Domain::Public,
            &policy,
            BatchReadBlobsRequest {
                instance_name: String::new(),
                digests: vec![proto; 17],
                acceptable_compressors: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            TEST_NOW,
        )
        .await;
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("8"),
            "17 x 4 MiB BatchReadBlobs must be rejected with RESOURCE_EXHAUSTED (8)"
        );
    }

    #[tokio::test]
    async fn update_action_result_rejects_missing_output_blobs_and_trees() {
        let (svc, policy) = make_reapi_service();
        let reapi_cfg = reapi::Config::default();
        let action_digest = digest_of(DigestAlg::Sha256, b"action-1");
        let missing_file_digest = digest_of(DigestAlg::Sha256, b"not-in-cas");

        let resp = handle_update_action_result(
            &svc,
            &Domain::Public,
            &policy,
            &reapi_cfg,
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                action_result: Some(ActionResult {
                    output_files: vec![OutputFile {
                        path: "out.o".to_owned(),
                        digest: Some(ProtoDigest::from_blob(&missing_file_digest)),
                        is_executable: false,
                        contents: Vec::new(),
                        ..OutputFile::default()
                    }],
                    ..ActionResult::default()
                }),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            TEST_NOW,
        )
        .await;
        assert_eq!(
            grpc_status_of(resp).await.as_deref(),
            Some("9"),
            "ActionResult referencing missing output file must fail with FAILED_PRECONDITION (9)"
        );

        let present_bytes = b"present-file-bytes";
        let present_digest = seed_blob(&svc, present_bytes).await;
        let tree_bytes = Tree {
            root: Some(Directory {
                files: vec![FileNode {
                    name: "a.txt".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&present_digest)),
                    is_executable: false,
                    ..FileNode::default()
                }],
                directories: Vec::new(),
                ..Directory::default()
            }),
            children: Vec::new(),
        }
        .encode_to_vec();
        let tree_digest = seed_blob(&svc, &tree_bytes).await;

        let ok_resp = handle_update_action_result(
            &svc,
            &Domain::Public,
            &policy,
            &reapi_cfg,
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                action_result: Some(ActionResult {
                    output_files: vec![OutputFile {
                        path: "out.o".to_owned(),
                        digest: Some(ProtoDigest::from_blob(&present_digest)),
                        is_executable: false,
                        contents: Vec::new(),
                        ..OutputFile::default()
                    }],
                    output_directories: vec![OutputDirectory {
                        path: "out-dir".to_owned(),
                        tree_digest: Some(ProtoDigest::from_blob(&tree_digest)),
                        root_directory_digest: None,
                        ..OutputDirectory::default()
                    }],
                    ..ActionResult::default()
                }),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(ok_resp).await.as_deref(), Some("0"));
    }

    #[tokio::test]
    async fn update_action_result_transitively_expands_nested_output_directories() {
        let (svc, policy) = make_reapi_service();
        let reapi_cfg = reapi::Config::default();

        let leaf_bytes = b"deep-leaf-output";
        let leaf_digest = digest_of(DigestAlg::Sha256, leaf_bytes);
        let sub_dir_bytes = Directory {
            files: vec![FileNode {
                name: "leaf.bin".to_owned(),
                digest: Some(ProtoDigest::from_blob(&leaf_digest)),
                is_executable: true,
                ..FileNode::default()
            }],
            directories: Vec::new(),
            ..Directory::default()
        }
        .encode_to_vec();
        let sub_dir_digest = seed_blob(&svc, &sub_dir_bytes).await;
        let root_dir_bytes = Directory {
            files: Vec::new(),
            directories: vec![DirectoryNode {
                name: "sub".to_owned(),
                digest: Some(ProtoDigest::from_blob(&sub_dir_digest)),
            }],
            ..Directory::default()
        }
        .encode_to_vec();
        let root_dir_digest = seed_blob(&svc, &root_dir_bytes).await;

        let action_digest = digest_of(DigestAlg::Sha256, b"nested-dir-action");
        let ar = ActionResult {
            output_directories: vec![OutputDirectory {
                path: "nested".to_owned(),
                tree_digest: None,
                root_directory_digest: Some(ProtoDigest::from_blob(&root_dir_digest)),
                ..OutputDirectory::default()
            }],
            ..ActionResult::default()
        };

        // Missing deep leaf -> FAILED_PRECONDITION.
        let resp = handle_update_action_result(
            &svc,
            &Domain::Public,
            &policy,
            &reapi_cfg,
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                action_result: Some(ar.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("9"));

        // Upload leaf -> UpdateActionResult & GetActionResult succeed.
        let _ = seed_blob(&svc, leaf_bytes).await;
        let ok_resp = handle_update_action_result(
            &svc,
            &Domain::Public,
            &policy,
            &reapi_cfg,
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                action_result: Some(ar),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            None,
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(ok_resp).await.as_deref(), Some("0"));

        let get_resp = handle_get_action_result(
            &svc,
            &Domain::Public,
            &policy,
            GetActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                digest_function: DIGEST_FUNCTION_SHA256,
                ..GetActionResultRequest::default()
            },
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(get_resp).await.as_deref(), Some("0"));
    }

    #[tokio::test]
    async fn batch_update_blobs_enforces_cumulative_decompressed_cap_and_entry_limit() {
        let (svc, _policy) = make_reapi_service();
        let tiny_blob = b"x";
        let tiny_proto = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, tiny_blob));
        let too_many: Vec<BatchUpdateBlobsRequestEntry> = (0..=MAX_BATCH_UPDATE_ENTRIES)
            .map(|_| BatchUpdateBlobsRequestEntry {
                digest: Some(tiny_proto.clone()),
                data: tiny_blob.to_vec(),
                compressor: COMPRESSOR_IDENTITY,
            })
            .collect();
        let resp = handle_batch_update_blobs(
            &svc,
            &Domain::Public,
            BatchUpdateBlobsRequest {
                instance_name: String::new(),
                requests: too_many,
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            svc.max_pack(),
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(resp).await.as_deref(), Some("8"));
    }

    #[tokio::test]
    async fn update_action_result_preserves_symlinks_execution_metadata_and_unknown_fields() {
        let (svc, policy) = make_reapi_service();
        let reapi_cfg = reapi::Config::default();
        let out_bytes = b"compiled-object";
        let out_digest = seed_blob(&svc, out_bytes).await;
        let action_digest = digest_of(DigestAlg::Sha256, b"symlink-meta-action");

        let mut raw_ar = ActionResult {
            output_files: vec![OutputFile {
                path: "libfoo.a".to_owned(),
                digest: Some(ProtoDigest::from_blob(&out_digest)),
                is_executable: false,
                contents: Vec::new(),
                ..OutputFile::default()
            }],
            output_file_symlinks: vec![OutputSymlink {
                path: "libfoo_link.a".to_owned(),
                target: "libfoo.a".to_owned(),
                ..OutputSymlink::default()
            }],
            execution_metadata: Some(ExecutedActionMetadata {
                worker: "builder-01".to_owned(),
                queued_timestamp: Some(ProtoTimestamp {
                    seconds: 1_700_000_000,
                    nanos: 123,
                }),
                worker_start_timestamp: None,
                worker_completed_timestamp: None,
                ..ExecutedActionMetadata::default()
            }),
            exit_code: 0,
            ..ActionResult::default()
        }
        .encode_to_vec();
        // Append an unknown protobuf field (tag 99, length-delimited) to verify lossless roundtrip.
        raw_ar.extend_from_slice(&[0x9a, 0x06, 0x04, b'e', b'x', b't', b'!']);

        let update_resp = handle_update_action_result(
            &svc,
            &Domain::Public,
            &policy,
            &reapi_cfg,
            UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                action_result: ActionResult::decode(raw_ar.as_slice()).ok(),
                digest_function: DIGEST_FUNCTION_SHA256,
            },
            Some(raw_ar.clone()),
            TEST_NOW,
        )
        .await;
        assert_eq!(grpc_status_of(update_resp).await.as_deref(), Some("0"));

        let get_resp = handle_get_action_result(
            &svc,
            &Domain::Public,
            &policy,
            GetActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action_digest)),
                digest_function: DIGEST_FUNCTION_SHA256,
                ..GetActionResultRequest::default()
            },
            TEST_NOW,
        )
        .await;
        let (st, raw_body) = grpc_status_and_body(get_resp).await;
        assert_eq!(st.as_deref(), Some("0"));
        let frames = decode_grpc_frames(&raw_body).unwrap_or_else(|e| panic!("frames: {e}"));
        assert_eq!(frames, vec![raw_ar.as_slice()]);
    }

    #[tokio::test]
    async fn bytestream_read_chunks_large_blobs_and_sends_grpc_trailers() {
        let (svc, policy) = make_reapi_service();
        let big: Vec<u8> = (0usize..(5 * 1024 * 1024 + 137))
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let bd = seed_blob(&svc, &big).await;

        let resp = handle_bytestream_read(
            &svc,
            &Domain::Public,
            &policy,
            ReadRequest {
                resource_name: format!("blobs/{}/{}", String::from_utf8_lossy(&bd.hash), bd.size),
                read_offset: 0,
                read_limit: 0,
            },
            bd,
            false,
            TEST_NOW,
        )
        .await;
        let (status, raw) = grpc_status_and_body(resp).await;
        assert_eq!(status.as_deref(), Some("0"));
        let frames = decode_grpc_frames(&raw).unwrap_or_else(|e| panic!("frames: {e}"));
        assert!(
            frames.len() >= 3,
            "5+ MiB blob must stream across multiple <=2 MiB ReadResponse frames"
        );
        let mut reassembled = Vec::with_capacity(big.len());
        for frame in frames {
            let msg = ReadResponse::decode(frame).unwrap_or_else(|e| panic!("decode: {e}"));
            assert!(msg.data.len() <= BYTESTREAM_READ_CHUNK_SIZE);
            reassembled.extend_from_slice(&msg.data);
        }
        assert_eq!(reassembled, big);
    }
}
