//! Zero-hydration GitHub Actions Cache v1/v2 surface adapter (Twirp
//! JSON/Protobuf, Azure BlockBlob XML uploads, and legacy v1 lookup) for
//! `terraned`.
//!
//! All lookups execute strictly under shared `state.read().await` locks via
//! native `ns = "actions"` point lookups and prefix scans, and archive
//! downloads stream chunk-by-chunk via `Body::from_stream`.

use std::collections::{BTreeMap, BTreeSet};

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
    self, ACTIONS_NAMESPACE, ActionsError, actions_archive_content_id, actions_key,
    actions_restore_prefix, decode_actions_key, decode_actions_meta, encode_actions_meta,
    normalize_key, valid_key,
};

use crate::service::TerranedService;

use super::auth::{
    AuthCheckError, SurfaceAuthContext, auth_error_http_for_policy, check_auth, parse_query_params,
    set_header, status_response, streaming_response,
};
use super::staging::ActionsUploadSession;
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, SurfaceExposurePolicy, SurfaceId, SurfaceWriter,
    persistence_failure_response, record_auth_error_metric,
};

fn is_valid_version(version: &[u8]) -> bool {
    version.len() == 64
        && version
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
    precomputed_body_hash: Option<[u8; 32]>,
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> Response<Body> {
    let required_verb = match raw_path {
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
        | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
            Verb::Commit
        }
        p if p.starts_with("/_terrane/actions-upload/") => Verb::Commit,
        _ => Verb::Read,
    };

    let (active_recalls, max_pack, actions_age) = {
        let state = service.inner.state.read().await;
        (
            state.active_recalls_for(&policy.domain, &service.inner.config),
            state.surfaces.max_pack,
            state.surfaces.effective_staging_age(SurfaceId::Actions),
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
    let mut writer_out = None;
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

    if !matches!(
        raw_path,
        "/_apis/artifactcache/cache"
            | "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL"
            | "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
            | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload"
    ) && !raw_path.starts_with("/_terrane/actions-download/")
        && !raw_path.starts_with("/_terrane/actions-upload/")
    {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    }

    let writer_token_id = writer_out.as_ref().map_or(GENESIS_HASH, |w| w.token_id);

    if raw_path == "/_apis/artifactcache/cache" {
        return handle_actions_legacy_lookup(
            service,
            policy,
            method,
            raw_query,
            now,
            nonce,
            actions_age,
        )
        .await;
    }

    if let Some(token_str) = raw_path.strip_prefix("/_terrane/actions-download/") {
        return handle_actions_download(service, policy, method, token_str, now, actions_age).await;
    }

    if let Some(token_str) = raw_path.strip_prefix("/_terrane/actions-upload/") {
        return handle_actions_block_upload(
            service,
            policy,
            method,
            token_str,
            raw_query,
            body,
            writer_token_id,
            now,
            max_pack,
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
                max_pack,
                actions_age,
            )
            .await
        }
        "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL" => {
            handle_twirp_get_download_url(service, policy, is_proto, body, now, nonce, actions_age)
                .await
        }
        _ => twirp_error(
            StatusCode::NOT_FOUND,
            "unimplemented",
            "unknown Twirp method",
        ),
    }
}

async fn handle_actions_legacy_lookup(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    raw_query: &str,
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
            let payload = json!({
                "cacheKey": String::from_utf8_lossy(&matched_key),
                "version": version,
                "archiveLocation": format!("/_terrane/actions-download/{dl_token}"),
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

    if *method == Method::HEAD {
        let Ok(Some(len)) = service.content_len_on_demand(&policy.domain, &cref).await else {
            return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
        };
        let mut r = status_response(StatusCode::OK, "application/octet-stream", Vec::new());
        set_header(&mut r, header::CONTENT_LENGTH, &len.to_string());
        return r;
    }

    let Ok(Some((total_len, stream))) = service
        .read_content_stream_on_demand(&policy.domain, &cref)
        .await
    else {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    };
    streaming_response(
        StatusCode::OK,
        "application/octet-stream",
        total_len,
        Body::from_stream(stream),
    )
}

#[allow(clippy::too_many_arguments)]
async fn handle_actions_block_upload(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    token_str: &str,
    raw_query: &str,
    body: &[u8],
    writer_token_id: Digest,
    now: u64,
    max_pack: usize,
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
    let mut staging = service.inner.staging.lock().await;
    staging.prune_expired(now, |_| actions_age);
    staging.ensure_actions_upload_loaded(token_str);

    let block_payload_template = staging.actions_block_payload(
        token_str,
        &match params.get("comp").map(String::as_str) {
            Some("block") => params
                .get("blockid")
                .map(|b| percent_decode(b))
                .unwrap_or_default(),
            _ => b"single".to_vec(),
        },
    );

    let Some(session) = staging.actions_uploads.get_mut(token_str) else {
        return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
    };
    if session.writer_token_id != writer_token_id {
        return auth_error_http_for_policy(AuthCheckError::Forbidden, policy);
    }
    let resp = match params.get("comp").map(String::as_str) {
        Some("block") => {
            let Some(block_id_raw) = params.get("blockid") else {
                return status_response(StatusCode::BAD_REQUEST, "application/json", Vec::new());
            };
            let block_id = percent_decode(block_id_raw);
            let prev_size = session.block_sizes.get(&block_id).copied().unwrap_or(0);
            let next_total = session
                .staged_bytes
                .saturating_sub(prev_size)
                .saturating_add(body.len());
            if next_total > max_pack {
                return status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "application/json",
                    Vec::new(),
                );
            }
            let mut payload = block_payload_template;
            if payload.overwrite(body).is_err() {
                return persistence_failure_response(SurfaceId::Actions, &policy.domain);
            }
            session.staged_bytes = next_total;
            session.block_sizes.insert(block_id.clone(), body.len());
            if !session.staged_order.iter().any(|b| b == &block_id) {
                session.staged_order.push(block_id.clone());
            }
            session.blocks.insert(block_id, payload);
            status_response(StatusCode::CREATED, "application/xml", Vec::new())
        }
        Some("blocklist") => {
            let Some(list) = parse_azure_block_list_xml(body) else {
                return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
            };
            let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
            let mut assembled_size: usize = 0;
            for block_id in &list {
                if !seen.insert(block_id.as_slice()) {
                    return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
                }
                let Some(&block_len) = session.block_sizes.get(block_id) else {
                    return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
                };
                let Some(next) = assembled_size.checked_add(block_len) else {
                    return status_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "application/xml",
                        Vec::new(),
                    );
                };
                if next > max_pack {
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
            let prev_size = session.block_sizes.get(&block_id).copied().unwrap_or(0);
            let next_total = session
                .staged_bytes
                .saturating_sub(prev_size)
                .saturating_add(body.len());
            if next_total > max_pack {
                return status_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "application/json",
                    Vec::new(),
                );
            }
            let mut payload = block_payload_template;
            if payload.overwrite(body).is_err() {
                return persistence_failure_response(SurfaceId::Actions, &policy.domain);
            }
            session.staged_bytes = next_total;
            session.block_sizes.insert(block_id.clone(), body.len());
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

    let signed_upload_url = {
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
        format!("/_terrane/actions-upload/{upload_token}")
    };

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
    max_pack: usize,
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
        (req.key, req.version, usize::try_from(req.size_bytes).ok())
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

    let (upload_token, entry_id, archive) = {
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
        let expected = size_bytes.filter(|&sz| sz > 0).map(|sz| sz as u64);
        let Some(archive) = session.assemble_blocks(&block_list, expected, max_pack) else {
            return twirp_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "missing staged blocks, duplicate block IDs, or size limit exceeded",
            );
        };
        (upload_token, session.entry_id, archive)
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

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Actions, &policy.domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(&policy.domain, writer.clone());
    let Ok((cref, _)) = pack_writer
        .write_content_stream(std::io::Cursor::new(&archive))
        .await
    else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };
    let Some(meta) = encode_actions_meta(&cref) else {
        return persistence_failure_response(SurfaceId::Actions, &policy.domain);
    };
    let entry = WalEntry {
        ns: ACTIONS_NAMESPACE.to_vec(),
        key: actions_key(version.as_bytes(), &norm_key),
        content_id: actions_archive_content_id(&archive),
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

async fn handle_twirp_get_download_url(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    is_proto: bool,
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
            let signed_download_url = format!("/_terrane/actions-download/{dl_token}");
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

pub(super) fn twirp_error(status: StatusCode, code: &str, msg: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(&json!({
        "code": code,
        "msg": msg,
    }))
    .unwrap_or_default();
    status_response(status, "application/json", bytes)
}
