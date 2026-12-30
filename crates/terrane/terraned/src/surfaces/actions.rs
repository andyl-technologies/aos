//! Zero-hydration GitHub Actions Cache v1/v2 surface adapter (Twirp
//! JSON/Protobuf, Azure BlockBlob XML uploads, and legacy v1 lookup) for
//! `terraned`.
//!
//! All lookups execute strictly under shared `state.read().await` locks via
//! native `ns = "actions"` point lookups and prefix scans. Archive downloads
//! stream chunk-by-chunk (including HTTP `Range` / `206 Partial Content`) via
//! `Body::from_stream`, block uploads stream to disk-backed staging and
//! finalize directly into `StreamingPackWriter` without buffering whole
//! archives in RAM, and pre-signed SAS upload/download URLs self-authorize via
//! their unpredictable tokens while Twirp RPCs honor both `Terrane-Proof` and
//! configured Bearer tokens.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode, header};
use prost::Message as _;
use serde::Deserialize;
use serde_json::json;
use terrane_authz::Verb;
use terrane_catalog::{EntryKind, GENESIS_HASH, WalEntry};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::hex_encode;
use terrane_format::domain::Domain;
use terrane_surfaces::actions::{
    self, ACTIONS_ARCHIVE_DOMAIN, ACTIONS_NAMESPACE, ActionsError, actions_key,
    actions_restore_prefix, decode_actions_key, decode_actions_meta, encode_actions_meta_with_size,
    normalize_key, valid_key,
};
use tokio::io::AsyncWriteExt as _;

use crate::service::TerranedService;

use super::auth::{
    AuthCheckError, ParsedHttpRange, SurfaceAuthContext, auth_error_http_for_policy, check_auth,
    derive_public_base_url, parse_http_range_header, parse_query_params, percent_decode_bytes,
    set_header, status_response, streaming_response,
};
use super::staging::{ActionsUploadSession, StagedPayload};
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, StreamedUploadFile, SurfaceExposurePolicy, SurfaceId,
    SurfaceWriter, persistence_failure_response, record_auth_error_metric,
};

/// Maximum accepted Azure `PutBlockList` XML payload size (4 MiB).
const MAX_BLOCKLIST_XML_BYTES: u64 = 4 * 1024 * 1024;

fn is_valid_version(version: &[u8]) -> bool {
    version.len() == 64
        && version
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn format_actions_url(service: &TerranedService, headers: &HeaderMap, path: &str) -> String {
    match derive_public_base_url(
        service.inner.config.public_url.as_deref(),
        service.inner.config.tls_enabled,
        headers,
    ) {
        Some(base) => format!("{base}{path}"),
        None => path.to_owned(),
    }
}

async fn lookup_live_actions_ref(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    version: &[u8],
    norm_key: &[u8],
    now: u64,
) -> Option<(ContentRef, u64)> {
    let key = actions_key(version, norm_key);
    let (rec, _) = service
        .lookup_surface_record(domain, policy, ACTIONS_NAMESPACE, &key, now)
        .await?;
    let cref = decode_actions_meta(&rec.val.metadata)?;
    Some((cref, rec.val.attested_at))
}

async fn match_actions_key(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    version: &[u8],
    primary_key: &[u8],
    restore_keys: &[Vec<u8>],
    now: u64,
) -> Option<Vec<u8>> {
    if !is_valid_version(version) || !valid_key(primary_key) {
        return None;
    }
    let norm_primary = normalize_key(primary_key);
    if lookup_live_actions_ref(service, domain, policy, version, &norm_primary, now)
        .await
        .is_some()
    {
        return Some(norm_primary);
    }

    for stem in restore_keys {
        let norm_stem = normalize_key(stem);
        if norm_stem.is_empty() {
            continue;
        }
        let prefix = actions_restore_prefix(version, &norm_stem);
        let scanned = service
            .scan_surface_records(domain, policy, ACTIONS_NAMESPACE, &prefix, now)
            .await;
        let mut stamps: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        let mut cand_keys: Vec<Vec<u8>> = Vec::new();
        for (rec, _) in scanned {
            if let Some((ver, nk)) = decode_actions_key(&rec.rkey.key)
                && ver == version
                && nk.starts_with(&norm_stem)
                && decode_actions_meta(&rec.val.metadata).is_some()
            {
                stamps.insert(nk.clone(), rec.val.attested_at);
                cand_keys.push(nk);
            }
        }
        if let Some(winner) = actions::best(&|k| stamps.get(k).copied().unwrap_or(0), &cand_keys) {
            return Some(winner);
        }
    }
    None
}

/// Computes `actions_archive_content_id` incrementally across ordered staged
/// block payloads without assembling the full archive in RAM.
fn hash_actions_blocks_streaming(payloads: &[StagedPayload]) -> std::io::Result<Digest> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ACTIONS_ARCHIVE_DOMAIN);
    hasher.update(&[0x00]);
    let mut buf = [0u8; 64 * 1024];
    for payload in payloads {
        match payload {
            StagedPayload::Memory(bytes) => {
                hasher.update(bytes);
            }
            StagedPayload::File { path, .. } => {
                let mut file = std::fs::File::open(path)?;
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
            }
        }
    }
    Ok(Digest::new(*hasher.finalize().as_bytes()))
}

/// Handles one HTTP request routed to the GitHub Actions Cache surface.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_actions(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    raw_target: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    precomputed_body_hash: Option<[u8; 32]>,
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> Response<Body> {
    let is_sas_upload = raw_path.starts_with("/_terrane/actions-upload/");
    let is_sas_download = raw_path.starts_with("/_terrane/actions-download/");
    let required_verb = match raw_path {
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
        | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
            Verb::Commit
        }
        _ if is_sas_upload => Verb::Commit,
        _ => Verb::Read,
    };

    let (active_recalls, actions_age) = {
        let state = service.inner.state.read().await;
        (
            state.active_recalls_for(&policy.domain, &service.inner.config),
            state.surfaces.effective_staging_age(SurfaceId::Actions),
        )
    };
    let upload_limit = service.effective_surface_upload_limit();

    // SAS upload and download URLs carry unguessable random tokens generated by
    // an already-authenticated Twirp RPC. When a stock `@actions/cache` client
    // hits the SAS URL without an `Authorization` header, the token itself
    // authorizes the transfer (respecting exposure enable/write policy). When
    // an `Authorization` header IS supplied (e.g. Terrane-Proof clients), full
    // signature and writer-identity isolation checks remain enforced.
    let has_explicit_auth =
        headers.contains_key(header::AUTHORIZATION) || preverified_writer.is_some();
    let sas_self_authorized = (is_sas_upload || is_sas_download) && !has_explicit_auth;

    let mut writer_out = None;
    if sas_self_authorized {
        if !policy.enabled || (required_verb == Verb::Commit && !policy.writable) {
            record_auth_error_metric(service, AuthCheckError::Forbidden);
            return auth_error_http_for_policy(AuthCheckError::Forbidden, policy);
        }
    } else {
        let auth = SurfaceAuthContext {
            issuers: &service.inner.config.issuers,
            bearer_tokens: &service.inner.config.surface_bearer_tokens,
            replay: &service.inner.replay,
            active_recalls: &active_recalls,
            now,
            nonce,
            precomputed_body_hash,
            preverified_writer,
            preverified_domain,
            selector_bytes: &[],
        };
        if let Err(err) = check_auth(
            SurfaceId::Actions,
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
            return auth_error_http_for_policy(err, policy);
        }
    }

    if !matches!(
        raw_path,
        "/_apis/artifactcache/cache"
            | "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL"
            | "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
            | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload"
    ) && !is_sas_download
        && !is_sas_upload
    {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    }

    let caller_writer_id = writer_out.as_ref().map(|w| w.token_id);
    let writer_token_id = caller_writer_id.unwrap_or(GENESIS_HASH);

    if raw_path == "/_apis/artifactcache/cache" {
        return handle_actions_legacy_lookup(
            service,
            policy,
            method,
            raw_query,
            headers,
            now,
            nonce,
            actions_age,
        )
        .await;
    }

    if let Some(token_str) = raw_path.strip_prefix("/_terrane/actions-download/") {
        return handle_actions_download(
            service,
            policy,
            method,
            token_str,
            headers,
            now,
            actions_age,
        )
        .await;
    }

    if let Some(token_str) = raw_path.strip_prefix("/_terrane/actions-upload/") {
        return handle_actions_block_upload(
            service,
            policy,
            method,
            token_str,
            raw_query,
            body,
            streamed_body,
            caller_writer_id,
            now,
            upload_limit,
            actions_age,
        )
        .await;
    }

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
            handle_twirp_create(
                service,
                policy,
                is_proto,
                headers,
                body,
                now,
                nonce,
                writer_token_id,
                actions_age,
            )
            .await
        }
        "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
            handle_twirp_finalize(
                service,
                policy,
                is_proto,
                body,
                now,
                writer_token_id,
                upload_limit,
                actions_age,
            )
            .await
        }
        "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL" => {
            handle_twirp_get_download_url(
                service,
                policy,
                is_proto,
                headers,
                body,
                now,
                nonce,
                actions_age,
            )
            .await
        }
        _ => twirp_error(
            StatusCode::NOT_FOUND,
            "unimplemented",
            "unknown Twirp method",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_actions_legacy_lookup(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    raw_query: &str,
    headers: &HeaderMap,
    now: u64,
    nonce: [u8; 16],
    actions_age: u64,
) -> Response<Body> {
    if *method != Method::GET {
        return status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "application/json",
            Vec::new(),
        );
    }
    let params = parse_query_params(raw_query);
    let (Some(keys_raw), Some(version)) = (params.get("keys"), params.get("version")) else {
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
    let version_bytes = version.as_bytes();
    let matched = match_actions_key(
        service,
        &policy.domain,
        policy,
        version_bytes,
        first_key,
        restore_keys,
        now,
    )
    .await;
    match matched {
        Some(matched_key) => {
            let dl_token = {
                let mut staging = service.inner.staging.lock().await;
                staging.prune_expired(now, |_| actions_age);
                staging.allocate_actions_download(
                    version_bytes.to_vec(),
                    matched_key.clone(),
                    now,
                    nonce,
                )
            };
            let rel_path = format!("/_terrane/actions-download/{dl_token}");
            let archive_location = format_actions_url(service, headers, &rel_path);
            let payload = json!({
                "cacheKey": String::from_utf8_lossy(&matched_key),
                "version": version,
                "archiveLocation": archive_location,
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            status_response(StatusCode::OK, "application/json", bytes)
        }
        None => status_response(StatusCode::NO_CONTENT, "application/json", Vec::new()),
    }
}

async fn handle_actions_download(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    token_str: &str,
    headers: &HeaderMap,
    now: u64,
    actions_age: u64,
) -> Response<Body> {
    if *method != Method::GET && *method != Method::HEAD {
        return status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "application/octet-stream",
            Vec::new(),
        );
    }
    let entry = {
        let mut staging = service.inner.staging.lock().await;
        staging.prune_expired(now, |_| actions_age);
        staging.get_actions_download(token_str)
    };
    let Some(entry) = entry else {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    };
    let Some((cref, _)) = lookup_live_actions_ref(
        service,
        &policy.domain,
        policy,
        &entry.version,
        &entry.norm_key,
        now,
    )
    .await
    else {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    };

    let Ok(Some(total_len)) = service.content_len_on_demand(&policy.domain, &cref).await else {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    };

    if *method == Method::HEAD {
        let mut r = status_response(StatusCode::OK, "application/octet-stream", Vec::new());
        set_header(&mut r, header::CONTENT_LENGTH, &total_len.to_string());
        set_header(&mut r, header::ACCEPT_RANGES, "bytes");
        return r;
    }

    match parse_http_range_header(headers, total_len) {
        ParsedHttpRange::Unsatisfiable => {
            let mut r = status_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "application/octet-stream",
                Vec::new(),
            );
            set_header(&mut r, header::ACCEPT_RANGES, "bytes");
            set_header(
                &mut r,
                header::CONTENT_RANGE,
                &format!("bytes */{total_len}"),
            );
            r
        }
        ParsedHttpRange::Single {
            start,
            end_inclusive,
        } => {
            let Ok(Some((actual_total, stream))) = service
                .read_content_range_stream_on_demand(&policy.domain, &cref, start, end_inclusive)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            };
            let slice_len = end_inclusive.saturating_sub(start).saturating_add(1);
            let mut r = streaming_response(
                StatusCode::PARTIAL_CONTENT,
                "application/octet-stream",
                slice_len,
                Body::from_stream(stream),
            );
            set_header(&mut r, header::ACCEPT_RANGES, "bytes");
            set_header(
                &mut r,
                header::CONTENT_RANGE,
                &format!("bytes {start}-{end_inclusive}/{actual_total}"),
            );
            r
        }
        ParsedHttpRange::None => {
            let Ok(Some((actual_total, stream))) = service
                .read_content_stream_on_demand(&policy.domain, &cref)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
            };
            let mut r = streaming_response(
                StatusCode::OK,
                "application/octet-stream",
                actual_total,
                Body::from_stream(stream),
            );
            set_header(&mut r, header::ACCEPT_RANGES, "bytes");
            r
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_actions_block_upload(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    token_str: &str,
    raw_query: &str,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    caller_writer_id: Option<Digest>,
    now: u64,
    upload_limit: u64,
    actions_age: u64,
) -> Response<Body> {
    if *method != Method::PUT {
        return status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "application/json",
            Vec::new(),
        );
    }
    let params = parse_query_params(raw_query);
    let comp = params.get("comp").map(String::as_str);

    // If `comp=blocklist`, read the small XML manifest off the temp file before
    // locking staging.
    let xml_body_opt = if comp == Some("blocklist") {
        let bytes: Cow<'_, [u8]> = match streamed_body {
            Some(ref sf) => {
                if sf.len > MAX_BLOCKLIST_XML_BYTES {
                    return status_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "application/xml",
                        Vec::new(),
                    );
                }
                let Ok(buf) = std::fs::read(sf.file.path()) else {
                    return persistence_failure_response(SurfaceId::Actions, &policy.domain);
                };
                Cow::Owned(buf)
            }
            None => Cow::Borrowed(body),
        };
        Some(bytes)
    } else {
        None
    };

    let mut staging = service.inner.staging.lock().await;
    staging.prune_expired(now, |_| actions_age);
    staging.ensure_actions_upload_loaded(token_str);

    let block_key_bytes = match comp {
        Some("block") => params
            .get("blockid")
            .map(|b| percent_decode_bytes(b))
            .unwrap_or_default(),
        _ => b"single".to_vec(),
    };
    let block_payload_template = staging.actions_block_payload(token_str, &block_key_bytes);
    let mut spill_key = Vec::with_capacity(token_str.len() + 1 + block_key_bytes.len());
    spill_key.extend_from_slice(token_str.as_bytes());
    spill_key.push(b':');
    spill_key.extend_from_slice(&block_key_bytes);
    let spill = staging.spill_path("actions-blocks", &spill_key);

    let Some(session) = staging.actions_uploads.get_mut(token_str) else {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    };
    // When the caller explicitly authenticated via `Authorization`, enforce
    // strict per-writer ownership isolation on the upload token.
    if let Some(writer_id) = caller_writer_id
        && session.writer_token_id != writer_id
    {
        return auth_error_http_for_policy(AuthCheckError::Forbidden, policy);
    }

    let chunk_len = streamed_body
        .as_ref()
        .map_or(body.len() as u64, |sf| sf.len);

    let resp = match comp {
        Some("block") => {
            let Some(block_id_raw) = params.get("blockid") else {
                return status_response(StatusCode::BAD_REQUEST, "application/json", Vec::new());
            };
            let block_id = percent_decode_bytes(block_id_raw);
            let prev_size = session.block_sizes.get(&block_id).copied().unwrap_or(0) as u64;
            let next_total = (session.staged_bytes as u64)
                .saturating_sub(prev_size)
                .saturating_add(chunk_len);
            if next_total > upload_limit {
                return status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "application/json",
                    Vec::new(),
                );
            }
            let mut payload = block_payload_template;
            let write_res = match streamed_body {
                Some(ref sf) => payload
                    .overwrite_from_file(sf.file.path(), spill)
                    .map(|_| ()),
                None => payload.overwrite(body),
            };
            if write_res.is_err() {
                return persistence_failure_response(SurfaceId::Actions, &policy.domain);
            }
            session.staged_bytes = usize::try_from(next_total).unwrap_or(usize::MAX);
            session.block_sizes.insert(
                block_id.clone(),
                usize::try_from(chunk_len).unwrap_or(usize::MAX),
            );
            if !session.staged_order.iter().any(|b| b == &block_id) {
                session.staged_order.push(block_id.clone());
            }
            session.blocks.insert(block_id, payload);
            status_response(StatusCode::CREATED, "application/xml", Vec::new())
        }
        Some("blocklist") => {
            let xml_slice = xml_body_opt.as_deref().unwrap_or(body);
            let Some(list) = parse_azure_block_list_xml(xml_slice) else {
                return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
            };
            let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
            let mut assembled_size: u64 = 0;
            for block_id in &list {
                if !seen.insert(block_id.as_slice()) {
                    return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
                }
                let Some(&block_len) = session.block_sizes.get(block_id) else {
                    return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
                };
                let Some(next) = assembled_size.checked_add(block_len as u64) else {
                    return status_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "application/xml",
                        Vec::new(),
                    );
                };
                if next > upload_limit {
                    return status_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "application/xml",
                        Vec::new(),
                    );
                }
                assembled_size = next;
            }
            session.block_list = Some(list);
            status_response(StatusCode::CREATED, "application/xml", Vec::new())
        }
        None => {
            // Single-shot PUT upload without comp=block.
            let block_id = b"single".to_vec();
            let prev_size = session.block_sizes.get(&block_id).copied().unwrap_or(0) as u64;
            let next_total = (session.staged_bytes as u64)
                .saturating_sub(prev_size)
                .saturating_add(chunk_len);
            if next_total > upload_limit {
                return status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "application/json",
                    Vec::new(),
                );
            }
            let mut payload = block_payload_template;
            let write_res = match streamed_body {
                Some(ref sf) => payload
                    .overwrite_from_file(sf.file.path(), spill)
                    .map(|_| ()),
                None => payload.overwrite(body),
            };
            if write_res.is_err() {
                return persistence_failure_response(SurfaceId::Actions, &policy.domain);
            }
            session.staged_bytes = usize::try_from(next_total).unwrap_or(usize::MAX);
            session.block_sizes.insert(
                block_id.clone(),
                usize::try_from(chunk_len).unwrap_or(usize::MAX),
            );
            session.blocks.insert(block_id.clone(), payload);
            session.block_list = Some(vec![block_id]);
            status_response(StatusCode::CREATED, "application/xml", Vec::new())
        }
        _ => status_response(StatusCode::BAD_REQUEST, "application/json", Vec::new()),
    };
    if let Some(session_ref) = staging.actions_uploads.get(token_str) {
        staging.persist_actions_upload(token_str, session_ref);
    }
    resp
}

#[allow(clippy::too_many_arguments)]
async fn handle_twirp_create(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    is_proto: bool,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
    nonce: [u8; 16],
    writer_token_id: Digest,
    actions_age: u64,
) -> Response<Body> {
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
        let Ok(req) = serde_json::from_slice::<JsonCreateCacheEntryRequest>(body) else {
            return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", "invalid JSON");
        };
        (req.key, req.version)
    };

    if !is_valid_version(version.as_bytes()) {
        return twirp_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            &ActionsError::InvalidVersion.to_string(),
        );
    }
    if !valid_key(key.as_bytes()) {
        return twirp_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            &ActionsError::InvalidKey.to_string(),
        );
    }
    let norm_key = normalize_key(key.as_bytes());
    if lookup_live_actions_ref(
        service,
        &policy.domain,
        policy,
        version.as_bytes(),
        &norm_key,
        now,
    )
    .await
    .is_some()
    {
        if is_proto {
            let msg = TwirpCreateCacheEntryResponse {
                ok: false,
                signed_upload_url: String::new(),
            };
            return status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec());
        }
        let bytes = serde_json::to_vec(&json!({
            "ok": false,
            "signed_upload_url": "",
        }))
        .unwrap_or_default();
        return status_response(StatusCode::OK, "application/json", bytes);
    }

    let upload_token = {
        let mut staging = service.inner.staging.lock().await;
        staging.prune_expired(now, |_| actions_age);
        // Only prune prior in-flight reservations belonging to the SAME writer.
        let doomed: Vec<String> = staging
            .actions_uploads
            .iter()
            .filter(|(_, s)| {
                s.writer_token_id == writer_token_id
                    && s.version == version.as_bytes()
                    && normalize_key(&s.key) == norm_key
            })
            .map(|(k, _)| k.clone())
            .collect();
        for tok in doomed {
            if let Some(old) = staging.actions_uploads.remove(&tok) {
                old.cleanup_disk();
            }
            staging.remove_actions_upload_disk(&tok);
        }
        if staging.actions_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE {
            return twirp_error(
                StatusCode::TOO_MANY_REQUESTS,
                "resource_exhausted",
                "too many active upload sessions",
            );
        }
        let entry_id = staging.next_actions_id;
        staging.next_actions_id = staging.next_actions_id.saturating_add(1);
        let upload_token = hex_encode(&nonce);
        let session = ActionsUploadSession {
            version: version.into_bytes(),
            key: key.into_bytes(),
            entry_id,
            writer_token_id,
            block_list: None,
            staged_order: Vec::new(),
            block_sizes: BTreeMap::new(),
            blocks: BTreeMap::new(),
            staged_bytes: 0,
            created_at: now,
        };
        staging.persist_actions_upload(&upload_token, &session);
        staging
            .actions_uploads
            .insert(upload_token.clone(), session);
        upload_token
    };
    let rel_path = format!("/_terrane/actions-upload/{upload_token}");
    let signed_upload_url = format_actions_url(service, headers, &rel_path);

    if is_proto {
        let msg = TwirpCreateCacheEntryResponse {
            ok: true,
            signed_upload_url,
        };
        status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec())
    } else {
        let bytes = serde_json::to_vec(&json!({
            "ok": true,
            "signed_upload_url": signed_upload_url,
        }))
        .unwrap_or_default();
        status_response(StatusCode::OK, "application/json", bytes)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_twirp_finalize(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    is_proto: bool,
    body: &[u8],
    now: u64,
    writer_token_id: Digest,
    upload_limit: u64,
    actions_age: u64,
) -> Response<Body> {
    let (key, version, size_bytes) = if is_proto {
        let Ok(req) = TwirpFinalizeCacheEntryRequest::decode(body) else {
            return twirp_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "invalid protobuf",
            );
        };
        (req.key, req.version, u64::try_from(req.size_bytes).ok())
    } else {
        let Ok(req) = serde_json::from_slice::<JsonFinalizeCacheEntryRequest>(body) else {
            return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", "invalid JSON");
        };
        (req.key, req.version, req.size_bytes)
    };

    if !is_valid_version(version.as_bytes()) {
        return twirp_error(
            StatusCode::BAD_REQUEST,
            "failed_precondition",
            &ActionsError::InvalidVersion.to_string(),
        );
    }
    if !valid_key(key.as_bytes()) {
        return twirp_error(
            StatusCode::BAD_REQUEST,
            "failed_precondition",
            &ActionsError::InvalidKey.to_string(),
        );
    }
    let norm_key = normalize_key(key.as_bytes());

    let (upload_token, entry_id, ordered_payloads) = {
        let mut staging = service.inner.staging.lock().await;
        staging.prune_expired(now, |_| actions_age);
        let found_token = staging
            .actions_uploads
            .iter()
            .find(|(_, s)| {
                s.writer_token_id == writer_token_id
                    && s.version == version.as_bytes()
                    && normalize_key(&s.key) == norm_key
            })
            .map(|(tok, _)| tok.clone());
        let Some(upload_token) = found_token else {
            return twirp_error(StatusCode::NOT_FOUND, "not_found", "upload not found");
        };
        let Some(session) = staging.actions_uploads.get(&upload_token) else {
            return twirp_error(StatusCode::NOT_FOUND, "not_found", "upload not found");
        };
        let block_list = session
            .block_list
            .clone()
            .unwrap_or_else(|| session.staged_order.clone());
        let expected = size_bytes.filter(|&sz| sz > 0);
        let mut seen = BTreeSet::new();
        let mut total: u64 = 0;
        let mut payloads = Vec::with_capacity(block_list.len());
        for id in &block_list {
            if !seen.insert(id.as_slice()) {
                return twirp_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_argument",
                    "duplicate block ID in block list",
                );
            }
            let Some(payload) = session.blocks.get(id) else {
                return twirp_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_argument",
                    "missing staged block",
                );
            };
            let Some(next) = total.checked_add(payload.len() as u64) else {
                return twirp_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_argument",
                    "archive size overflow",
                );
            };
            if next > upload_limit {
                return twirp_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_argument",
                    "archive size limit exceeded",
                );
            }
            total = next;
            payloads.push(payload.clone());
        }
        if let Some(exp) = expected
            && total != exp
        {
            return twirp_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "assembled archive size does not match size_bytes",
            );
        }
        (upload_token, session.entry_id, payloads)
    };

    // Refuse duplicate commit if key already exists live.
    if lookup_live_actions_ref(
        service,
        &policy.domain,
        policy,
        version.as_bytes(),
        &norm_key,
        now,
    )
    .await
    .is_some()
    {
        return twirp_error(
            StatusCode::CONFLICT,
            "failed_precondition",
            &ActionsError::AlreadyExists.to_string(),
        );
    }

    let hash_payloads = ordered_payloads.clone();
    let Ok(Ok(content_id)) =
        tokio::task::spawn_blocking(move || hash_actions_blocks_streaming(&hash_payloads)).await
    else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Actions, &policy.domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(&policy.domain, writer.clone());

    // Stream ordered staged blocks directly into `StreamingPackWriter` through
    // a 64 KiB backpressured duplex pipe so multi-hundred-MiB archives never
    // materialize in RAM.
    let (mut tx, rx) = tokio::io::duplex(64 * 1024);
    let producer = async move {
        for payload in ordered_payloads {
            let mut reader = payload.open_async_reader().await?;
            tokio::io::copy(&mut reader, &mut tx).await?;
        }
        tx.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    let (prod_res, write_res) = tokio::join!(producer, pack_writer.write_content_stream(rx));
    let (Ok(()), Ok((cref, written_size))) = (prod_res, write_res) else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };

    let Some(meta) = encode_actions_meta_with_size(&cref, written_size) else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };
    let entry = WalEntry {
        ns: ACTIONS_NAMESPACE.to_vec(),
        key: actions_key(version.as_bytes(), &norm_key),
        content_id,
        metadata: meta,
        attested_at: now,
        kind: EntryKind::Live,
    };
    let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };
    if service
        .publish_surface_delta(
            &policy.domain,
            &bundle,
            &writer,
            vec![entry],
            uploaded_packs,
            now,
        )
        .await
        .is_err()
    {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    }

    {
        let mut staging = service.inner.staging.lock().await;
        if let Some(removed) = staging.actions_uploads.remove(&upload_token) {
            removed.cleanup_disk();
        }
        staging.remove_actions_upload_disk(&upload_token);
    }

    if is_proto {
        let msg = TwirpFinalizeCacheEntryResponse {
            ok: true,
            entry_id: i64::try_from(entry_id).unwrap_or(i64::MAX),
        };
        status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec())
    } else {
        let bytes = serde_json::to_vec(&json!({
            "ok": true,
            "entry_id": entry_id,
        }))
        .unwrap_or_default();
        status_response(StatusCode::OK, "application/json", bytes)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_twirp_get_download_url(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    is_proto: bool,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
    nonce: [u8; 16],
    actions_age: u64,
) -> Response<Body> {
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
            return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", "invalid JSON");
        };
        (req.key, req.restore_keys, req.version)
    };
    let restore_bytes: Vec<Vec<u8>> = restore_keys.into_iter().map(String::into_bytes).collect();
    let version_bytes = version.as_bytes();
    let matched = match_actions_key(
        service,
        &policy.domain,
        policy,
        version_bytes,
        key.as_bytes(),
        &restore_bytes,
        now,
    )
    .await;
    match matched {
        Some(matched_key) => {
            let dl_token = {
                let mut staging = service.inner.staging.lock().await;
                staging.prune_expired(now, |_| actions_age);
                staging.allocate_actions_download(
                    version_bytes.to_vec(),
                    matched_key.clone(),
                    now,
                    nonce,
                )
            };
            let matched_str = String::from_utf8_lossy(&matched_key).into_owned();
            let rel_path = format!("/_terrane/actions-download/{dl_token}");
            let signed_download_url = format_actions_url(service, headers, &rel_path);
            if is_proto {
                let msg = TwirpGetDownloadUrlResponse {
                    ok: true,
                    signed_download_url,
                    matched_key: matched_str,
                };
                status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec())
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
                status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec())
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
    size_bytes: Option<u64>,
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

// ---------------------------------------------------------------------------
// Strict deterministic XML state-machine parser for Azure PutBlockList
// ---------------------------------------------------------------------------

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str) -> Self {
        let stripped = src.strip_prefix('\u{feff}').unwrap_or(src);
        Self {
            src: stripped,
            pos: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.rest().as_bytes().first().copied() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_comment(&mut self) -> Option<bool> {
        if !self.rest().starts_with("<!--") {
            return Some(false);
        }
        self.pos += 4;
        let end = self.rest().find("-->")?;
        // XML forbids `--` inside comment bodies.
        if self.rest()[..end].contains("--") {
            return None;
        }
        self.pos += end + 3;
        Some(true)
    }

    fn skip_pi(&mut self) -> Option<bool> {
        if !self.rest().starts_with("<?") {
            return Some(false);
        }
        self.pos += 2;
        let end = self.rest().find("?>")?;
        if end == 0 {
            return None;
        }
        self.pos += end + 2;
        Some(true)
    }

    fn skip_prolog_misc(&mut self) -> Option<()> {
        loop {
            self.skip_ws();
            if self.skip_comment()? {
                continue;
            }
            if self.skip_pi()? {
                continue;
            }
            return Some(());
        }
    }

    fn skip_ws_and_comments(&mut self) -> Option<()> {
        loop {
            self.skip_ws();
            if !self.skip_comment()? {
                return Some(());
            }
        }
    }

    fn parse_qname(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let mut colon_count = 0usize;
        let mut last_was_colon = false;
        for (idx, ch) in self.rest().char_indices() {
            let valid = if idx == 0 {
                ch.is_ascii_alphabetic() || ch == '_'
            } else {
                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':')
            };
            if !valid {
                break;
            }
            if ch == ':' {
                colon_count += 1;
                if colon_count > 1 || idx == 0 {
                    return None;
                }
                last_was_colon = true;
            } else {
                last_was_colon = false;
            }
            self.pos = start + idx + ch.len_utf8();
        }
        if self.pos == start || last_was_colon {
            return None;
        }
        Some(&self.src[start..self.pos])
    }

    /// Parses an opening tag starting at `<` (caller has verified `<` and not `</`).
    /// Returns `(qname, self_closing)`.
    fn parse_open_tag(&mut self) -> Option<(&'a str, bool)> {
        if !self.rest().starts_with('<') {
            return None;
        }
        self.pos += 1;
        let qname = self.parse_qname()?;
        loop {
            let ws_before = self.pos;
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Some((qname, true));
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                return Some((qname, false));
            }
            // Attributes must be preceded by whitespace.
            if self.pos == ws_before {
                return None;
            }
            let _attr_name = self.parse_qname()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return None;
            }
            self.pos += 1;
            self.skip_ws();
            let quote = match self.rest().as_bytes().first().copied() {
                Some(b'"') => '"',
                Some(b'\'') => '\'',
                _ => return None,
            };
            self.pos += 1;
            let mut found_end = false;
            while let Some(ch) = self.rest().chars().next() {
                self.pos += ch.len_utf8();
                if ch == quote {
                    found_end = true;
                    break;
                }
                if ch == '<' {
                    return None;
                }
            }
            if !found_end {
                return None;
            }
        }
    }

    /// Parses a closing tag `</qname>` verifying exact QName equality.
    fn parse_close_tag(&mut self, expected_qname: &str) -> Option<()> {
        if !self.rest().starts_with("</") {
            return None;
        }
        self.pos += 2;
        let qname = self.parse_qname()?;
        if qname != expected_qname {
            return None;
        }
        self.skip_ws();
        if !self.rest().starts_with('>') {
            return None;
        }
        self.pos += 1;
        Some(())
    }

    /// Parses character data, CDATA sections, XML comments, and entity
    /// references up to the next `</` closing tag, rejecting nested elements
    /// and malformed entities.
    fn parse_text_until_close(&mut self) -> Option<String> {
        let mut out = String::new();
        while !self.is_eof() {
            let rest = self.rest();
            if rest.starts_with("</") {
                return Some(out);
            }
            if rest.starts_with("<![CDATA[") {
                self.pos += 9;
                let end = self.rest().find("]]>")?;
                out.push_str(&self.rest()[..end]);
                self.pos += end + 3;
                continue;
            }
            if rest.starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if rest.starts_with('<') {
                // Nested child elements or stray `<` inside `<Latest>` are invalid.
                return None;
            }
            if rest.starts_with('&') {
                self.pos += 1;
                let semi = self.rest().find(';')?;
                let entity = &self.rest()[..semi];
                self.pos += semi + 1;
                let ch = decode_xml_entity(entity)?;
                out.push(ch);
                continue;
            }
            let ch = rest.chars().next()?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        None
    }
}

fn decode_xml_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let num = entity.strip_prefix('#')?;
            let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                if hex.is_empty() {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()?
            } else {
                if num.is_empty() {
                    return None;
                }
                num.parse::<u32>().ok()?
            };
            // Reject NUL and surrogate/out-of-range code points per XML 1.0.
            if code == 0 {
                return None;
            }
            char::from_u32(code)
        }
    }
}

fn xml_local_name(qname: &str) -> &str {
    qname.split_once(':').map_or(qname, |(_, local)| local)
}

/// Strictly parses an Azure BlockBlob XML `<BlockList>` document.
///
/// Supports optional UTF-8 BOM, XML declarations (`<?xml ... ?>`), comments,
/// namespace prefixes (`<ns:BlockList>`, `<ns:Latest>`), attributes, CDATA
/// sections, and XML entities while rejecting malformed, truncated, nested,
/// unknown-element, or empty documents.
pub(crate) fn parse_azure_block_list_xml(xml: &[u8]) -> Option<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(xml).ok()?;
    let mut cur = XmlCursor::new(text);
    cur.skip_prolog_misc()?;

    if cur.rest().starts_with("</") {
        return None;
    }
    let (root_qname, root_self_closing) = cur.parse_open_tag()?;
    if xml_local_name(root_qname) != "BlockList" || root_self_closing {
        return None;
    }

    let mut ids = Vec::new();
    loop {
        cur.skip_ws_and_comments()?;
        if cur.rest().starts_with("</") {
            cur.parse_close_tag(root_qname)?;
            break;
        }
        let (child_qname, child_self_closing) = cur.parse_open_tag()?;
        if !matches!(
            xml_local_name(child_qname),
            "Latest" | "Uncommitted" | "Committed"
        ) || child_self_closing
        {
            return None;
        }
        let raw_text = cur.parse_text_until_close()?;
        cur.parse_close_tag(child_qname)?;
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return None;
        }
        ids.push(trimmed.as_bytes().to_vec());
    }

    cur.skip_ws_and_comments()?;
    if !cur.is_eof() {
        return None;
    }

    if ids.is_empty() { None } else { Some(ids) }
}

pub(super) fn twirp_error(status: StatusCode, code: &str, msg: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(&json!({
        "code": code,
        "msg": msg,
    }))
    .unwrap_or_default();
    status_response(status, "application/json", bytes)
}

#[cfg(test)]
mod tests {
    use super::parse_azure_block_list_xml;

    #[test]
    fn xml_parser_handles_declarations_namespaces_attributes_cdata_and_entities() {
        let doc = concat!(
            "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>",
            "<!-- leading comment -->",
            "<ns:BlockList xmlns:ns=\"http://schemas.microsoft.com/azure\">",
            "  <ns:Latest attr=\"1\">  a&amp;b&#61;&#x3D;  </ns:Latest>",
            "  <Uncommitted x='y'><![CDATA[raw<id>&ok]]></Uncommitted>",
            "  <Committed>plain<!-- mid -->id</Committed>",
            "</ns:BlockList><!-- trailing -->"
        );
        let parsed = parse_azure_block_list_xml(doc.as_bytes())
            .unwrap_or_else(|| panic!("expected valid XML BlockList"));
        assert_eq!(
            parsed,
            vec![
                b"a&b==".to_vec(),
                b"raw<id>&ok".to_vec(),
                b"plainid".to_vec(),
            ]
        );
    }

    #[test]
    fn xml_parser_rejects_malformed_and_invalid_blocklists() {
        for bad in [
            "",
            "<BlockList/>",
            "<BlockList></BlockList>",
            "<Other><Latest>abc</Latest></Other>",
            "<BlockList><Unknown>abc</Unknown></BlockList>",
            "<BlockList><Latest>abc</Uncommitted></BlockList>",
            "<BlockList><ns:Latest>abc</Latest></BlockList>",
            "<BlockList><Latest><Nested/>abc</Latest></BlockList>",
            "<BlockList><Latest>a&bogus;b</Latest></BlockList>",
            "<BlockList><Latest>a&b</Latest></BlockList>",
            "<BlockList><Latest>   </Latest></BlockList>",
            "<BlockList><Latest>abc</Latest></BlockList>trailing",
            "<BlockList><Latest attr=unquoted>abc</Latest></BlockList>",
            "<!-- bad -- comment --><BlockList><Latest>abc</Latest></BlockList>",
        ] {
            assert!(
                parse_azure_block_list_xml(bad.as_bytes()).is_none(),
                "expected rejection for malformed XML: {bad}"
            );
        }
    }
}
