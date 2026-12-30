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

use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use bytes::Bytes;
use flate2::read::GzDecoder;
use futures_util::{StreamExt as _, stream};
use http_body::Frame;
use http_body_util::{BodyExt as _, Full, StreamBody};
use prost::Message as _;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use terrane_authz::{SELECTOR_HEADER, Token, Verb, parse_selector_header_bytes};
use terrane_catalog::{EntryKind, Record, Selector, WalEntry, selector_admitted_by_token};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::{blake3_hash, hex_encode};
use terrane_format::domain::Domain;
use terrane_surfaces::nix::decompress_zstd_stream;
use terrane_surfaces::reapi::{
    self, BlobDigest, Capabilities, Compressor, DEFAULT_MAX_TREE_DEPTH, DigestAlg,
    REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE, action_key, action_result_content_id,
    cas_blob_content_id, decode_reapi_action_meta, decode_reapi_blob_meta, digest_of, empty_digest,
    encode_reapi_action_meta_with_details, encode_reapi_blob_meta_with_size,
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
    COMPRESSOR_IDENTITY, COMPRESSOR_ZSTD, Directory, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GRPC_FAILED_PRECONDITION, GRPC_INTERNAL, GRPC_INVALID_ARGUMENT,
    GRPC_NOT_FOUND, GRPC_OK, GRPC_PERMISSION_DENIED, GRPC_UNAUTHENTICATED, GRPC_UNIMPLEMENTED,
    GetActionResultRequest, GetCapabilitiesRequest, GetTreeRequest, GetTreeResponse, ProtoDigest,
    ProtoStatus, QueryWriteStatusRequest, QueryWriteStatusResponse, ReadRequest, ReadResponse,
    ServerCapabilities, Tree, UpdateActionResultRequest, WriteRequest, WriteResponse,
    digest_alg_from_proto,
};

use crate::service::TerranedService;

use super::auth::{
    AuthCheckError, SurfaceAuthContext, auth_error_http_for_policy, check_auth, set_header,
    status_response,
};
use super::staging::ReapiUploadSession;
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, StreamedUploadFile, SurfaceExposurePolicy, SurfaceId,
    SurfaceWriter, persistence_failure_response, record_auth_error_metric,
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

/// Maximum cumulative bytes inlined into an `ActionResult` when honoring
/// `inline_stdout`, `inline_stderr`, and `inline_output_files` (4 MiB).
const MAX_ACTION_RESULT_INLINE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of directories visited during one `ContentAddressableStorage/GetTree` RPC.
const MAX_GET_TREE_DIRECTORIES: usize = 16_384;

/// Maximum explicit `page_size` honored per `GetTree` request.
const MAX_GET_TREE_PAGE_SIZE: usize = 1024;

/// Number of `Directory` messages grouped per streamed `GetTreeResponse` gRPC frame.
const DEFAULT_GET_TREE_FRAME_DIRS: usize = 64;

/// Maximum decompressed size of a single compressed gRPC frame (64 MiB).
const MAX_GRPC_DECOMPRESSED_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Standard gRPC `RESOURCE_EXHAUSTED` status code.
const GRPC_RESOURCE_EXHAUSTED: i32 = 8;

/// Payload threshold above which zstd encode/decode is offloaded via `spawn_blocking`.
const SPAWN_BLOCKING_ZSTD_THRESHOLD: usize = 64 * 1024;

/// Metadata extracted incrementally from a disk-backed streaming `ByteStream/Write`
/// request without buffering all frames in RAM.
struct StreamedByteStreamWrite {
    resource_name: String,
    digest: BlobDigest,
    zstd_compressed: bool,
    first_offset: u64,
    total_data_len: u64,
    finish_write: bool,
    data_file: tempfile::NamedTempFile,
}

/// Decoded REAPI v2 or Google ByteStream request ready for domain-scoped
/// authorization and execution.
enum ParsedReapiCall {
    GetCapabilities(GetCapabilitiesRequest),
    FindMissingBlobs(FindMissingBlobsRequest),
    BatchReadBlobs(BatchReadBlobsRequest),
    BatchUpdateBlobs(BatchUpdateBlobsRequest),
    GetTree(GetTreeRequest),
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
    headers: &HeaderMap,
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
            | "/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree"
            | "/build.bazel.remote.execution.v2.ActionCache/GetActionResult"
            | "/google.bytestream.ByteStream/Read"
            | "/google.bytestream.ByteStream/QueryWriteStatus"
            | "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
            | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
            | "/google.bytestream.ByteStream/Write"
    ) {
        return Err(fail(None, GRPC_UNIMPLEMENTED, "unknown REAPI method"));
    }

    let grpc_encoding = headers
        .get("grpc-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let frames = match decode_grpc_frames_with_encoding(
        body,
        grpc_encoding,
        MAX_GRPC_DECOMPRESSED_FRAME_BYTES,
    ) {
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
            let req = GetCapabilitiesRequest::decode(frames[0].as_slice()).map_err(|_| {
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
            let req = FindMissingBlobsRequest::decode(frames[0].as_slice()).map_err(|_| {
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
            let req = BatchReadBlobsRequest::decode(frames[0].as_slice())
                .map_err(|_| fail(None, GRPC_INVALID_ARGUMENT, "invalid BatchReadBlobsRequest"))?;
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
            Ok((ParsedReapiCall::BatchReadBlobs(req), resolved))
        }
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree" => {
            let req = GetTreeRequest::decode(frames[0].as_slice())
                .map_err(|_| fail(None, GRPC_INVALID_ARGUMENT, "invalid GetTreeRequest"))?;
            let resolved =
                resolve_reapi_instance(default_instance_name, default_domain, &req.instance_name)
                    .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;
            Ok((ParsedReapiCall::GetTree(req), resolved))
        }
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs" => {
            let req = BatchUpdateBlobsRequest::decode(frames[0].as_slice()).map_err(|_| {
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
            let req = GetActionResultRequest::decode(frames[0].as_slice()).map_err(|_| {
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
            let req = UpdateActionResultRequest::decode(frames[0].as_slice()).map_err(|_| {
                fail(
                    None,
                    GRPC_INVALID_ARGUMENT,
                    "invalid UpdateActionResultRequest",
                )
            })?;
            let raw_action_result = extract_proto_length_delimited_field(&frames[0], 3);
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
            let req = ReadRequest::decode(frames[0].as_slice()).map_err(|_| {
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
            let frame_slices: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            parse_bytestream_write_frames(default_instance_name, default_domain, &frame_slices)
        }
        "/google.bytestream.ByteStream/QueryWriteStatus" => {
            let req = QueryWriteStatusRequest::decode(frames[0].as_slice()).map_err(|_| {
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

/// Extracts the optional single `Terrane-Selector` header as decoded canonical
/// CBOR bytes, failing closed on repeated or malformed base64url headers.
fn parse_reapi_selector_header(headers: &HeaderMap) -> Result<Option<Vec<u8>>, ()> {
    let mut values = headers.get_all(SELECTOR_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    parse_selector_header_bytes(first.as_bytes())
        .map(Some)
        .map_err(|_| ())
}

/// Attaches verified provenance initial headers (`Terrane-Domain`,
/// `Terrane-Token-Id`, `Terrane-Content-Digest`, and `Terrane-Origin-*`) to a
/// `GRPC_OK` `ActionCache/GetActionResult` response without placing
/// `grpc-status` in initial headers.
fn attach_reapi_provenance_headers(resp: &mut Response<Body>, domain: &Domain, rec: &Record) {
    if let Ok(rendered_domain) = domain.render() {
        set_header(
            resp,
            HeaderName::from_static("terrane-domain"),
            &rendered_domain,
        );
    }
    set_header(
        resp,
        HeaderName::from_static("terrane-token-id"),
        &hex_encode(rec.val.writer_token_id.as_bytes()),
    );
    set_header(
        resp,
        HeaderName::from_static("terrane-content-digest"),
        &hex_encode(rec.val.content_id.as_bytes()),
    );
    for (k, v) in &rec.val.origin_claims {
        let Ok(raw_key) = std::str::from_utf8(k) else {
            continue;
        };
        let Ok(raw_val) = std::str::from_utf8(v) else {
            continue;
        };
        let stripped = raw_key.strip_prefix("origin.").unwrap_or(raw_key);
        if stripped.is_empty() {
            continue;
        }
        let header_name = format!(
            "terrane-origin-{}",
            stripped.to_ascii_lowercase().replace('_', "-")
        );
        if let Ok(name) = HeaderName::from_bytes(header_name.as_bytes()) {
            set_header(resp, name, raw_val);
        }
    }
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
    selector_bytes: &[u8],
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
                    selector_bytes,
                    &service.inner.config.issuers,
                    &service.inner.config.surface_bearer_tokens,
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
        bearer_tokens: &service.inner.config.surface_bearer_tokens,
        selector_bytes,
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
/// against `ns = "reapi-cas"` on demand (zero `state.to_store()` cloning!),
/// returning the sorted deduplicated list of referenced `reapi-cas` catalog
/// keys (`<alg>:<hex>`) for compaction closure protection.
async fn verify_action_result_outputs_on_demand(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    alg: DigestAlg,
    raw_ar: &[u8],
    now: u64,
) -> Result<Vec<Vec<u8>>, (i32, String)> {
    let result = ActionResult::decode(raw_ar).map_err(|_| {
        (
            GRPC_INVALID_ARGUMENT,
            "invalid or corrupt action result output digests".to_owned(),
        )
    })?;

    let mut direct_blobs: Vec<BlobDigest> = Vec::new();
    let mut dir_queue: Vec<(BlobDigest, usize)> = Vec::new();
    let mut referenced_cas_keys: BTreeSet<Vec<u8>> = BTreeSet::new();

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
            referenced_cas_keys.insert(action_key(&tree_blob));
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
        } else {
            referenced_cas_keys.insert(action_key(bd));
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
        referenced_cas_keys.insert(action_key(&dir_digest));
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
            referenced_cas_keys.insert(action_key(&file_digest));
        }
        for sub_digest in subdirs {
            dir_queue.push((sub_digest, depth + 1));
        }
    }

    Ok(referenced_cas_keys.into_iter().collect())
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
        bearer_tokens: &service.inner.config.surface_bearer_tokens,
        selector_bytes: &[],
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
    streamed_body: Option<StreamedUploadFile>,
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
    let upload_limit = service.effective_surface_upload_limit();

    let required_verb = match raw_path {
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
        | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
        | "/google.bytestream.ByteStream/Write" => Verb::Commit,
        _ => Verb::Read,
    };

    let is_get_action_result =
        raw_path == "/build.bazel.remote.execution.v2.ActionCache/GetActionResult";
    let (selector_malformed, selector_bytes) = if is_get_action_result {
        match parse_reapi_selector_header(headers) {
            Ok(Some(bytes)) => (false, bytes),
            Ok(None) => (false, Vec::new()),
            Err(()) => (true, Vec::new()),
        }
    } else {
        (false, Vec::new())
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
            &selector_bytes,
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

    // Streaming disk-backed path for `google.bytestream.ByteStream/Write` (> 128 MiB).
    if raw_path == "/google.bytestream.ByteStream/Write"
        && let Some(sf) = streamed_body
    {
        let grpc_encoding = headers
            .get("grpc-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .map(str::to_owned);
        let default_instance = reapi_config.instance_name.clone();
        let default_dom = default_policy.domain.clone();
        let staging_dir = service.inner.config.staging_dir.clone();
        let parse_res = tokio::task::spawn_blocking(move || {
            parse_bytestream_write_from_file(
                sf.file.path(),
                grpc_encoding.as_deref(),
                &default_instance,
                &default_dom,
                staging_dir.as_deref(),
                upload_limit,
            )
        })
        .await;

        let parsed_streamed = match parse_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(failure)) => {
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
                    &selector_bytes,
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
            Err(_) => {
                return (
                    grpc_error(GRPC_INTERNAL, "ByteStream frame parser task failed"),
                    default_policy.domain,
                );
            }
        };

        let (streamed_write, target_domain) = parsed_streamed;
        let eff_policy = {
            let state = service.inner.state.read().await;
            state.surfaces.effective_reapi_policy(&target_domain)
        };
        let caller_writer = match authorize_reapi_call(
            service,
            &eff_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            precomputed_body_hash,
            &selector_bytes,
            now,
            nonce,
            preverified_writer,
            preverified_domain,
        )
        .await
        {
            Ok(writer) => writer,
            Err(resp) => return (*resp, target_domain),
        };
        let caller_token = caller_writer.as_ref().and_then(|w| w.token.as_ref());

        let resp = handle_bytestream_write_streamed(
            service,
            &target_domain,
            streamed_write,
            upload_limit,
            reapi_age,
            now,
            caller_token,
        )
        .await;
        return (resp, target_domain);
    }

    let (parsed_call, target_domain) = match parse_reapi_call(
        &reapi_config.instance_name,
        &default_policy.domain,
        raw_path,
        headers,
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
                &selector_bytes,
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
    let caller_writer = match authorize_reapi_call(
        service,
        &eff_policy,
        required_verb,
        method,
        raw_target,
        headers,
        body,
        precomputed_body_hash,
        &selector_bytes,
        now,
        nonce,
        preverified_writer,
        preverified_domain,
    )
    .await
    {
        Ok(writer) => writer,
        Err(resp) => return (*resp, target_domain),
    };
    let caller_token = caller_writer.as_ref().and_then(|w| w.token.as_ref());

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
        ParsedReapiCall::GetTree(req) => {
            handle_get_tree(service, &target_domain, &eff_policy, req, now).await
        }
        ParsedReapiCall::BatchUpdateBlobs(req) => {
            handle_batch_update_blobs(service, &target_domain, req, max_pack, now, caller_token)
                .await
        }
        ParsedReapiCall::GetActionResult(req) => {
            handle_get_action_result(
                service,
                &target_domain,
                &eff_policy,
                req,
                selector_malformed,
                &selector_bytes,
                caller_token,
                now,
            )
            .await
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
                caller_token,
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
                usize::try_from(upload_limit).unwrap_or(usize::MAX),
                reapi_age,
                now,
                caller_token,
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

/// Implements `ContentAddressableStorage/GetTree`: walks `Directory` protobufs
/// recursively via BFS from `root_digest` using on-demand ranged pack reads,
/// honoring bounded depth, cycle dedup, `page_size`, and `page_token`.
async fn handle_get_tree(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: GetTreeRequest,
    now: u64,
) -> Response<Body> {
    let Some(alg) = digest_alg_from_proto(req.digest_function) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "unsupported digest_function");
    };
    let Some(root_digest) = req.root_digest.and_then(|d| d.into_blob(alg)) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "missing or invalid root_digest");
    };
    if !valid_digest(&root_digest) {
        return grpc_error(GRPC_INVALID_ARGUMENT, "invalid root_digest");
    }
    if req.page_size < 0 {
        return grpc_error(GRPC_INVALID_ARGUMENT, "negative page_size");
    }
    let start_offset: usize = if req.page_token.is_empty() {
        0
    } else {
        match req.page_token.parse::<usize>() {
            Ok(offset) => offset,
            Err(_) => return grpc_error(GRPC_INVALID_ARGUMENT, "invalid page_token"),
        }
    };

    let Some(root_raw) = read_cas_blob_bytes(service, domain, policy, &root_digest, now).await
    else {
        return grpc_error(GRPC_NOT_FOUND, "root directory not found");
    };
    let Ok(root_dir) = Directory::decode(root_raw.as_slice()) else {
        return grpc_error(GRPC_INVALID_ARGUMENT, "corrupt root Directory protobuf");
    };

    // Deterministic BFS traversal bounded by depth and total directory count.
    let mut visited: BTreeSet<Vec<u8>> = BTreeSet::new();
    visited.insert(root_digest.hash.clone());
    let mut directories: Vec<Directory> = Vec::new();
    let mut queue: VecDeque<(Directory, usize)> = VecDeque::new();
    queue.push_back((root_dir, 0));

    while let Some((dir, depth)) = queue.pop_front() {
        let children = dir.directories.clone();
        directories.push(dir);
        if directories.len() >= MAX_GET_TREE_DIRECTORIES {
            break;
        }
        if depth >= DEFAULT_MAX_TREE_DEPTH {
            continue;
        }
        for sub in children {
            let Some(sub_proto) = sub.digest else {
                continue;
            };
            let Some(sub_bd) = sub_proto.into_blob(alg) else {
                continue;
            };
            if !valid_digest(&sub_bd) || !visited.insert(sub_bd.hash.clone()) {
                continue;
            }
            if let Some(sub_raw) = read_cas_blob_bytes(service, domain, policy, &sub_bd, now).await
                && let Ok(sub_dir) = Directory::decode(sub_raw.as_slice())
            {
                queue.push_back((sub_dir, depth + 1));
            }
        }
    }

    if start_offset >= directories.len() {
        return grpc_ok(&GetTreeResponse {
            directories: Vec::new(),
            next_page_token: String::new(),
        });
    }

    let (slice, next_page_token) = if req.page_size > 0 {
        let page_limit = usize::try_from(req.page_size)
            .unwrap_or(MAX_GET_TREE_PAGE_SIZE)
            .min(MAX_GET_TREE_PAGE_SIZE);
        let end = start_offset
            .saturating_add(page_limit)
            .min(directories.len());
        let token = if end < directories.len() {
            end.to_string()
        } else {
            String::new()
        };
        (&directories[start_offset..end], token)
    } else {
        (&directories[start_offset..], String::new())
    };

    let mut framed = Vec::new();
    let chunks: Vec<&[Directory]> = slice.chunks(DEFAULT_GET_TREE_FRAME_DIRS).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let msg = GetTreeResponse {
            directories: chunk.to_vec(),
            next_page_token: if is_last {
                next_page_token.clone()
            } else {
                String::new()
            },
        };
        framed.extend_from_slice(&encode_grpc_frame(&msg));
    }
    grpc_ok_framed(framed)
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
    caller_token: Option<&Token>,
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

        let Ok((cref, written_size)) = pack_writer
            .write_content_stream(std::io::Cursor::new(&raw))
            .await
        else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        let Some(meta) = encode_reapi_blob_meta_with_size(&cref, written_size) else {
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
            .publish_surface_delta_with_caller(
                domain,
                &bundle,
                &writer,
                caller_token,
                wal_entries,
                uploaded_packs,
                now,
            )
            .await
            .is_err()
        {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        }
    }
    grpc_ok(&BatchUpdateBlobsResponse { responses })
}

#[allow(clippy::too_many_arguments)]
async fn handle_get_action_result(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    req: GetActionResultRequest,
    selector_malformed: bool,
    selector_bytes: &[u8],
    caller_token: Option<&Token>,
    now: u64,
) -> Response<Body> {
    // Fail closed on malformed `Terrane-Selector` before any digest lookup so
    // present and absent action digests behave identically.
    let requested_selector = if selector_malformed {
        return grpc_error(GRPC_INVALID_ARGUMENT, "malformed Terrane-Selector header");
    } else if !selector_bytes.is_empty() {
        let Ok(sel) = Selector::decode(selector_bytes) else {
            return grpc_error(GRPC_INVALID_ARGUMENT, "malformed Terrane-Selector header");
        };
        if sel.encode().ok().as_deref() != Some(selector_bytes) {
            return grpc_error(GRPC_INVALID_ARGUMENT, "malformed Terrane-Selector header");
        }
        if let Some(tok) = caller_token
            && !selector_admitted_by_token(tok, &sel)
        {
            return grpc_error(GRPC_NOT_FOUND, "action result not found");
        }
        Some(sel)
    } else {
        None
    };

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
        .lookup_surface_record_with_selector(
            domain,
            policy,
            requested_selector.as_ref(),
            REAPI_AC_NAMESPACE,
            &key,
            now,
        )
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

    let wants_inline =
        req.inline_stdout || req.inline_stderr || !req.inline_output_files.is_empty();
    if !wants_inline {
        let mut resp = grpc_ok_raw(&raw_ar);
        attach_reapi_provenance_headers(&mut resp, domain, &rec);
        return resp;
    }

    let Ok(mut ar) = ActionResult::decode(raw_ar.as_slice()) else {
        let mut resp = grpc_ok_raw(&raw_ar);
        attach_reapi_provenance_headers(&mut resp, domain, &rec);
        return resp;
    };
    let mut inlined_total: u64 = 0;

    if req.inline_stdout
        && ar.stdout_raw.is_empty()
        && let Some(d) = &ar.stdout_digest
        && let Some(bd) = d.clone().into_blob(alg)
        && inlined_total.saturating_add(bd.size) <= MAX_ACTION_RESULT_INLINE_BYTES
        && let Some(bytes) = read_cas_blob_bytes(service, domain, policy, &bd, now).await
    {
        inlined_total = inlined_total.saturating_add(bytes.len() as u64);
        ar.stdout_raw = bytes;
    }

    if req.inline_stderr
        && ar.stderr_raw.is_empty()
        && let Some(d) = &ar.stderr_digest
        && let Some(bd) = d.clone().into_blob(alg)
        && inlined_total.saturating_add(bd.size) <= MAX_ACTION_RESULT_INLINE_BYTES
        && let Some(bytes) = read_cas_blob_bytes(service, domain, policy, &bd, now).await
    {
        inlined_total = inlined_total.saturating_add(bytes.len() as u64);
        ar.stderr_raw = bytes;
    }

    if !req.inline_output_files.is_empty() {
        let requested_paths: BTreeSet<&str> =
            req.inline_output_files.iter().map(String::as_str).collect();
        for file in &mut ar.output_files {
            if !requested_paths.contains(file.path.as_str()) || !file.contents.is_empty() {
                continue;
            }
            if let Some(d) = &file.digest
                && let Some(bd) = d.clone().into_blob(alg)
                && inlined_total.saturating_add(bd.size) <= MAX_ACTION_RESULT_INLINE_BYTES
                && let Some(bytes) = read_cas_blob_bytes(service, domain, policy, &bd, now).await
            {
                inlined_total = inlined_total.saturating_add(bytes.len() as u64);
                file.contents = bytes;
            }
        }
    }

    let mut resp = grpc_ok(&ar);
    attach_reapi_provenance_headers(&mut resp, domain, &rec);
    resp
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
    caller_token: Option<&Token>,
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

    let referenced_cas_keys = match verify_action_result_outputs_on_demand(
        service,
        domain,
        policy,
        alg,
        &encoded_ar,
        now,
    )
    .await
    {
        Ok(keys) => keys,
        Err((code, msg)) => return grpc_error(code, &msg),
    };

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Reapi, domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
    let Ok((cref, written_size)) = pack_writer
        .write_content_stream(std::io::Cursor::new(&encoded_ar))
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let Some(meta) =
        encode_reapi_action_meta_with_details(&cref, written_size, &referenced_cas_keys)
    else {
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
        .publish_surface_delta_with_caller(
            domain,
            &bundle,
            &writer,
            caller_token,
            vec![entry],
            uploaded_packs,
            now,
        )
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
    caller_token: Option<&Token>,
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
    let Ok((cref, written_size)) = pack_writer
        .write_content_stream(std::io::Cursor::new(&raw))
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let Some(meta) = encode_reapi_blob_meta_with_size(&cref, written_size) else {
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
        .publish_surface_delta_with_caller(
            domain,
            &bundle,
            &writer,
            caller_token,
            vec![entry],
            uploaded_packs,
            now,
        )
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

/// Incrementally parses 5-byte gRPC `WriteRequest` frames from a disk-backed
/// temp file (supporting `grpc-encoding: gzip` / `zstd`), streaming decoded
/// `WriteRequest.data` chunks directly into a disk-backed temp file without
/// buffering multi-hundred-MiB uploads in RAM.
fn parse_bytestream_write_from_file(
    wire_path: &Path,
    grpc_encoding: Option<&str>,
    default_instance_name: &[u8],
    default_domain: &Domain,
    staging_dir: Option<&Path>,
    upload_limit: u64,
) -> Result<(StreamedByteStreamWrite, Domain), ReapiParseFailure> {
    let fail =
        |resolved_domain: Option<Domain>, code: i32, message: &'static str| ReapiParseFailure {
            resolved_domain,
            code,
            message,
        };

    let wire_file = std::fs::File::open(wire_path).map_err(|_| {
        fail(
            None,
            GRPC_INTERNAL,
            "failed to open streamed ByteStream body",
        )
    })?;
    let mut reader = io::BufReader::new(wire_file);

    let mut data_tmp = match staging_dir {
        Some(dir) => {
            let incoming = dir.join("incoming");
            let _ = std::fs::create_dir_all(&incoming);
            tempfile::NamedTempFile::new_in(&incoming).map_err(|_| {
                fail(
                    None,
                    GRPC_INTERNAL,
                    "failed to create ByteStream staging file",
                )
            })?
        }
        None => tempfile::NamedTempFile::new().map_err(|_| {
            fail(
                None,
                GRPC_INTERNAL,
                "failed to create ByteStream staging file",
            )
        })?,
    };

    let mut first_resolved_domain: Option<Domain> = None;
    let mut resource_name = String::new();
    let mut first_offset: Option<u64> = None;
    let mut expected_offset: u64 = 0;
    let mut total_data_len: u64 = 0;
    let mut finish_write = false;
    let mut frame_count = 0usize;

    let mut hdr = [0u8; 5];
    loop {
        let mut read_so_far = 0usize;
        while read_so_far < 5 {
            match reader.read(&mut hdr[read_so_far..]) {
                Ok(0) => break,
                Ok(n) => read_so_far += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Err(fail(
                        first_resolved_domain,
                        GRPC_INVALID_ARGUMENT,
                        "failed reading gRPC frame header",
                    ));
                }
            }
        }
        if read_so_far == 0 {
            break;
        }
        if read_so_far < 5 {
            return Err(fail(
                first_resolved_domain,
                GRPC_INVALID_ARGUMENT,
                "truncated gRPC frame header",
            ));
        }

        let compressed_flag = hdr[0];
        let frame_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if frame_len > MAX_GRPC_DECOMPRESSED_FRAME_BYTES {
            return Err(fail(
                first_resolved_domain,
                GRPC_INVALID_ARGUMENT,
                "gRPC frame exceeds per-frame size limit",
            ));
        }
        let mut raw_frame = vec![0u8; frame_len];
        if reader.read_exact(&mut raw_frame).is_err() {
            return Err(fail(
                first_resolved_domain,
                GRPC_INVALID_ARGUMENT,
                "truncated gRPC frame payload",
            ));
        }
        let frame_bytes = match compressed_flag {
            0 => raw_frame,
            1 => {
                decompress_grpc_frame(&raw_frame, grpc_encoding, MAX_GRPC_DECOMPRESSED_FRAME_BYTES)
                    .map_err(|msg| {
                        fail(first_resolved_domain.clone(), GRPC_INVALID_ARGUMENT, msg)
                    })?
            }
            _ => {
                return Err(fail(
                    first_resolved_domain,
                    GRPC_INVALID_ARGUMENT,
                    "invalid gRPC compression flag",
                ));
            }
        };

        let req = WriteRequest::decode(frame_bytes.as_slice()).map_err(|_| {
            fail(
                first_resolved_domain.clone(),
                GRPC_INVALID_ARGUMENT,
                "invalid ByteStream WriteRequest",
            )
        })?;
        frame_count += 1;

        if first_resolved_domain.is_none()
            && !req.resource_name.is_empty()
            && let Some((instance, _, _)) = parse_bytestream_write_resource(&req.resource_name)
            && let Some(resolved) =
                resolve_reapi_instance(default_instance_name, default_domain, &instance)
        {
            first_resolved_domain = Some(resolved);
        }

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
        if finish_write {
            return Err(fail(
                first_resolved_domain,
                GRPC_INVALID_ARGUMENT,
                "trailing frame after finish_write",
            ));
        }
        let Ok(offset) = u64::try_from(req.write_offset) else {
            return Err(fail(
                first_resolved_domain,
                GRPC_INVALID_ARGUMENT,
                "negative write_offset",
            ));
        };
        if let Some(first) = first_offset {
            let _ = first;
            if offset != expected_offset {
                return Err(fail(
                    first_resolved_domain,
                    GRPC_INVALID_ARGUMENT,
                    "out-of-order write_offset",
                ));
            }
        } else {
            first_offset = Some(offset);
            expected_offset = offset;
        }
        let chunk_len = req.data.len() as u64;
        let next_offset = expected_offset.checked_add(chunk_len).ok_or_else(|| {
            fail(
                first_resolved_domain.clone(),
                GRPC_INVALID_ARGUMENT,
                "ByteStream upload exceeds maximum allowed size",
            )
        })?;
        if next_offset > upload_limit {
            return Err(fail(
                first_resolved_domain,
                GRPC_INVALID_ARGUMENT,
                "ByteStream upload exceeds maximum allowed size",
            ));
        }
        if !req.data.is_empty() {
            data_tmp.as_file_mut().write_all(&req.data).map_err(|_| {
                fail(
                    first_resolved_domain.clone(),
                    GRPC_INTERNAL,
                    "failed staging ByteStream data",
                )
            })?;
        }
        expected_offset = next_offset;
        total_data_len = total_data_len.saturating_add(chunk_len);
        if req.finish_write {
            finish_write = true;
        }
    }

    if frame_count == 0 {
        return Err(fail(
            None,
            GRPC_INVALID_ARGUMENT,
            "malformed gRPC length-prefixed frame",
        ));
    }
    data_tmp
        .as_file_mut()
        .flush()
        .map_err(|_| fail(first_resolved_domain.clone(), GRPC_INTERNAL, "flush failed"))?;

    let (instance, digest, zstd_compressed) = parse_bytestream_write_resource(&resource_name)
        .ok_or_else(|| fail(None, GRPC_INVALID_ARGUMENT, "invalid write resource_name"))?;
    let resolved = resolve_reapi_instance(default_instance_name, default_domain, &instance)
        .ok_or_else(|| fail(None, GRPC_NOT_FOUND, "unknown instance_name"))?;

    Ok((
        StreamedByteStreamWrite {
            resource_name,
            digest,
            zstd_compressed,
            first_offset: first_offset.unwrap_or(0),
            total_data_len,
            finish_write,
            data_file: data_tmp,
        },
        resolved,
    ))
}

fn stream_hash_file_for_reapi(path: &Path, alg: DigestAlg) -> io::Result<(BlobDigest, Digest)> {
    let mut file = std::fs::File::open(path)?;
    let mut sha256 = Sha256::new();
    let mut blake3_hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if alg == DigestAlg::Sha256 {
            sha256.update(&buf[..n]);
        }
        blake3_hasher.update(&buf[..n]);
        size = size.saturating_add(n as u64);
    }
    let blake3_bytes = *blake3_hasher.finalize().as_bytes();
    let hash_hex = match alg {
        DigestAlg::Sha256 => {
            let s: [u8; 32] = sha256.finalize().into();
            hex_encode(&s).into_bytes()
        }
        DigestAlg::Blake3 => hex_encode(&blake3_bytes).into_bytes(),
    };
    let blob_digest = BlobDigest {
        alg,
        hash: hash_hex,
        size,
    };
    let content_id = Digest::new(blake3_bytes);
    Ok((blob_digest, content_id))
}

/// Commits a disk-backed streaming `ByteStream/Write` session directly into
/// `StreamingPackWriter` without buffering the whole blob in RAM.
#[allow(clippy::too_many_arguments)]
async fn handle_bytestream_write_streamed(
    service: &TerranedService,
    domain: &Domain,
    streamed: StreamedByteStreamWrite,
    upload_limit: u64,
    reapi_age: u64,
    now: u64,
    caller_token: Option<&Token>,
) -> Response<Body> {
    let StreamedByteStreamWrite {
        resource_name,
        digest,
        zstd_compressed,
        first_offset,
        total_data_len,
        finish_write,
        data_file,
    } = streamed;

    if digest.size > upload_limit {
        return grpc_error(
            GRPC_INVALID_ARGUMENT,
            "blob size exceeds maximum allowed payload",
        );
    }

    // Phase 1: append into disk-backed upload session under staging lock.
    let staged_payload = {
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

        let current_len = staging
            .reapi_uploads
            .get(&resource_name)
            .map_or(0u64, |s| s.payload.len() as u64);
        if first_offset != current_len {
            return grpc_error(GRPC_INVALID_ARGUMENT, "out-of-order write_offset");
        }
        let Some(next_total) = current_len.checked_add(total_data_len) else {
            return grpc_error(
                GRPC_INVALID_ARGUMENT,
                "ByteStream upload exceeds maximum allowed size",
            );
        };
        if next_total > upload_limit {
            return grpc_error(
                GRPC_INVALID_ARGUMENT,
                "ByteStream upload exceeds maximum allowed size",
            );
        }

        if !staging.reapi_uploads.contains_key(&resource_name) {
            let payload = staging.new_payload("reapi", resource_name.as_bytes());
            staging.persist_reapi_meta(&resource_name, now);
            staging.reapi_uploads.insert(
                resource_name.clone(),
                ReapiUploadSession {
                    payload,
                    created_at: now,
                },
            );
        }
        let fallback = staging.spill_path("reapi", resource_name.as_bytes());
        let Some(session) = staging.reapi_uploads.get_mut(&resource_name) else {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        };
        if session
            .payload
            .append_from_file(data_file.path(), fallback)
            .is_err()
        {
            return persistence_failure_response(SurfaceId::Reapi, domain);
        }
        let committed_len = session.payload.len();
        if !finish_write {
            return grpc_ok(&WriteResponse {
                committed_size: i64::try_from(committed_len).unwrap_or(i64::MAX),
            });
        }
        session.payload.clone()
    };

    let cleanup_session = || async {
        let mut staging = service.inner.staging.lock().await;
        if let Some(removed) = staging.reapi_uploads.remove(&resource_name) {
            removed.payload.cleanup_disk();
        }
        staging.remove_reapi_meta_disk(&resource_name);
    };

    if !valid_digest(&digest) {
        cleanup_session().await;
        return grpc_error(GRPC_INVALID_ARGUMENT, "invalid digest");
    }

    // Phase 2: materialize uncompressed file path (streaming zstd decode if needed)
    // and stream-hash without buffering the whole blob in RAM!
    let staging_dir = service.inner.config.staging_dir.clone();
    let expected_size = digest.size;
    let alg = digest.alg;
    let prepared = tokio::task::spawn_blocking(
        move || -> Result<(Option<tempfile::NamedTempFile>, std::path::PathBuf, BlobDigest, Digest), &'static str> {
            let make_tmp = || -> Result<tempfile::NamedTempFile, &'static str> {
                match &staging_dir {
                    Some(dir) => {
                        let incoming = dir.join("incoming");
                        let _ = std::fs::create_dir_all(&incoming);
                        tempfile::NamedTempFile::new_in(&incoming)
                            .map_err(|_| "failed creating temp file")
                    }
                    None => tempfile::NamedTempFile::new().map_err(|_| "failed creating temp file"),
                }
            };

            let (owned_tmp, raw_path) = if zstd_compressed {
                let mut decomp_tmp = make_tmp()?;
                let cap = expected_size.min(upload_limit);
                let written = match &staged_payload {
                    super::staging::StagedPayload::Memory(buf) => {
                        let mut out = io::BufWriter::new(decomp_tmp.as_file_mut());
                        let n = decompress_zstd_stream(io::Cursor::new(buf), &mut out, cap)
                            .map_err(|_| "zstd decode failed or size mismatch")?;
                        out.flush().map_err(|_| "zstd flush failed")?;
                        n
                    }
                    super::staging::StagedPayload::File { path, .. } => {
                        let src = std::fs::File::open(path)
                            .map_err(|_| "zstd decode failed or size mismatch")?;
                        let mut out = io::BufWriter::new(decomp_tmp.as_file_mut());
                        let n = decompress_zstd_stream(io::BufReader::new(src), &mut out, cap)
                            .map_err(|_| "zstd decode failed or size mismatch")?;
                        out.flush().map_err(|_| "zstd flush failed")?;
                        n
                    }
                };
                if written != expected_size {
                    return Err("zstd decode failed or size mismatch");
                }
                let p = decomp_tmp.path().to_path_buf();
                (Some(decomp_tmp), p)
            } else {
                match &staged_payload {
                    super::staging::StagedPayload::File { path, .. } => (None, path.clone()),
                    super::staging::StagedPayload::Memory(buf) => {
                        let mut tmp = make_tmp()?;
                        tmp.as_file_mut()
                            .write_all(buf)
                            .map_err(|_| "failed writing temp file")?;
                        tmp.as_file_mut()
                            .flush()
                            .map_err(|_| "failed flushing temp file")?;
                        let p = tmp.path().to_path_buf();
                        (Some(tmp), p)
                    }
                }
            };

            let (computed_digest, content_id) = stream_hash_file_for_reapi(&raw_path, alg)
                .map_err(|_| "failed hashing staged blob")?;
            Ok((owned_tmp, raw_path, computed_digest, content_id))
        },
    )
    .await;

    let (_keep_alive_tmp, raw_path, computed_digest, content_id) = match prepared {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(msg)) => {
            cleanup_session().await;
            return grpc_error(GRPC_INVALID_ARGUMENT, msg);
        }
        Err(_) => {
            cleanup_session().await;
            return persistence_failure_response(SurfaceId::Reapi, domain);
        }
    };

    if computed_digest != digest {
        cleanup_session().await;
        return grpc_error(GRPC_INVALID_ARGUMENT, "digest mismatch");
    }

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Reapi, domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
    let Ok(async_file) = tokio::fs::File::open(&raw_path).await else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let Ok((cref, written_size)) = pack_writer.write_content_stream(async_file).await else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let Some(meta) = encode_reapi_blob_meta_with_size(&cref, written_size) else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    let entry = WalEntry {
        ns: REAPI_CAS_NAMESPACE.to_vec(),
        key: action_key(&digest),
        content_id,
        metadata: meta,
        attested_at: now,
        kind: EntryKind::Live,
    };
    let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    };
    if service
        .publish_surface_delta_with_caller(
            domain,
            &bundle,
            &writer,
            caller_token,
            vec![entry],
            uploaded_packs,
            now,
        )
        .await
        .is_err()
    {
        return persistence_failure_response(SurfaceId::Reapi, domain);
    }

    cleanup_session().await;
    let committed_size = i64::try_from(written_size).unwrap_or(i64::MAX);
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

/// Decodes one or more concatenated 5-byte gRPC length-prefixed frames,
/// decompressing frames with `flag == 1` according to `grpc_encoding`
/// (`"gzip"` or `"zstd"`) with a strict `max_decompressed_per_frame` cap.
///
/// # Errors
///
/// Returns an error description if any frame is truncated, exceeds the
/// decompressed cap, or uses an unsupported `grpc-encoding`.
pub fn decode_grpc_frames_with_encoding(
    mut body: &[u8],
    grpc_encoding: Option<&str>,
    max_decompressed_per_frame: usize,
) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut frames = Vec::new();
    while !body.is_empty() {
        if body.len() < 5 {
            return Err("truncated gRPC frame header");
        }
        let compressed = body[0];
        let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        let rest = &body[5..];
        if rest.len() < len {
            return Err("truncated gRPC frame payload");
        }
        let payload = &rest[..len];
        let decoded = match compressed {
            0 => payload.to_vec(),
            1 => decompress_grpc_frame(payload, grpc_encoding, max_decompressed_per_frame)?,
            _ => return Err("invalid gRPC compression flag"),
        };
        frames.push(decoded);
        body = &rest[len..];
    }
    Ok(frames)
}

fn decompress_grpc_frame(
    payload: &[u8],
    grpc_encoding: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let enc = grpc_encoding.unwrap_or("").trim();
    if enc.eq_ignore_ascii_case("gzip") {
        let mut decoder = GzDecoder::new(payload).take(limit);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|_| "corrupt gzip gRPC frame")?;
        if out.len() > max_bytes {
            return Err("decompressed gzip gRPC frame exceeds limit");
        }
        Ok(out)
    } else if enc.eq_ignore_ascii_case("zstd") {
        let decoder = zstd::stream::read::Decoder::new(payload)
            .map_err(|_| "corrupt zstd gRPC frame")?
            .take(limit);
        let mut out = Vec::new();
        let mut limited = decoder;
        limited
            .read_to_end(&mut out)
            .map_err(|_| "corrupt zstd gRPC frame")?;
        if out.len() > max_bytes {
            return Err("decompressed zstd gRPC frame exceeds limit");
        }
        Ok(out)
    } else {
        Err("unsupported grpc-encoding for compressed gRPC frame")
    }
}

/// Decodes one or more concatenated uncompressed 5-byte gRPC length-prefixed frames.
///
/// # Errors
///
/// Returns an error description if any frame is truncated or uses compressed
/// framing (use [`decode_grpc_frames_with_encoding`] for compressed frames).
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
        .header("grpc-accept-encoding", "identity, gzip, zstd")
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
        .header("grpc-accept-encoding", "identity, gzip, zstd")
        .body(Body::new(stream_body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Builds a gRPC Trailers-Only error response (`grpc-status` and `grpc-message`
/// in initial headers with an empty DATA body).
pub(super) fn grpc_error(code: i32, message: &str) -> Response<Body> {
    let mut resp = status_response(StatusCode::OK, "application/grpc", Vec::new());
    set_header(
        &mut resp,
        HeaderName::from_static("grpc-accept-encoding"),
        "identity, gzip, zstd",
    );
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
            allow_dangling: false,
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
            None,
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
            None,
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
            None,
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
            None,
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
            None,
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
            None,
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
            false,
            &[],
            None,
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
            None,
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
            None,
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
            false,
            &[],
            None,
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
