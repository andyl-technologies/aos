//! Zero-hydration Nix binary-cache HTTP surface adapter for `terraned`.
//!
//! Reads execute strictly under shared `state.read().await` locks with
//! on-demand catalog lookups and streaming `Body::from_stream` NAR downloads.
//! Writes offload NAR decompression/validation to Tokio's blocking pool,
//! stream new payloads directly through `StreamingPackWriter`, and publish
//! exact `ns = "nix"` WAL deltas without cloning or hydrating full surface state.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use terrane_authz::Verb;
use terrane_catalog::{EntryKind, GENESIS_HASH, RecallTarget, WalEntry};
use terrane_core::base::Digest;
use terrane_core::ident::sha256_hash;
use terrane_format::domain::Domain;
use terrane_nar::base32;
use terrane_nar::nar;
use terrane_nar::narinfo::{self, KEY_SIG, Narinfo};
use terrane_nar::store_path::StorePath;
use terrane_surfaces::nix::{
    self, Config as NixConfig, Decompressor as _, NIX_NAMESPACE, NixBindingPayload,
    NixBindingWalMeta, NixError, ProductionDecompressor, StagedInfo,
};

use crate::service::{SurfaceKeyLookup, TerranedService};

use super::auth::{
    SurfaceAuthContext, auth_error_http_for_policy, check_auth, status_response, streaming_response,
};
use super::staging::StagedNixNar;
use super::{
    SurfaceExposurePolicy, SurfaceId, SurfaceWriter, persistence_failure_response,
    record_auth_error_metric,
};

/// Decoded live Nix binding retrieved on demand from the unified catalog.
struct LiveNixBinding {
    payload: NixBindingPayload,
    content_id: Digest,
    nar_hash: Vec<u8>,
    nar_size: u64,
    writer_token_id: Digest,
    cosigner_token_ids: Vec<Digest>,
}

async fn load_live_nix_binding(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    store_dir: &[u8],
    hash: &[u8],
    now: u64,
) -> Option<LiveNixBinding> {
    let (rec, cosigners) = service
        .lookup_surface_record(domain, policy, NIX_NAMESPACE, hash, now)
        .await?;
    let meta = NixBindingWalMeta::decode(&rec.val.metadata)?;
    let payload_bytes = service
        .read_content_bytes_on_demand(domain, &meta.payload_content_ref)
        .await
        .ok()??;
    let payload = NixBindingPayload::decode(&payload_bytes)?;
    let (_, facts) = narinfo::read(store_dir, &payload.narinfo).ok()?;
    if let Ok(mut cache) = service.inner.nix_nar_hash_cache.lock() {
        cache.put(
            (domain.clone(), facts.nar_hash.clone()),
            payload.store_path.hash.clone(),
        );
    }
    Some(LiveNixBinding {
        payload,
        content_id: rec.val.content_id,
        nar_hash: facts.nar_hash,
        nar_size: facts.nar_size,
        writer_token_id: rec.val.writer_token_id,
        cosigner_token_ids: cosigners,
    })
}

async fn find_live_nar_binding(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    store_dir: &[u8],
    nar_hash: &[u8],
    now: u64,
) -> Option<LiveNixBinding> {
    // 1. O(1) bounded LRU hit: `(domain, nar_hash) -> store_path.hash`.
    let cached_path_hash = {
        let mut cache = service
            .inner
            .nix_nar_hash_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.get(&(domain.clone(), nar_hash.to_vec())).cloned()
    };
    if let Some(path_hash) = cached_path_hash
        && let Some(binding) =
            load_live_nix_binding(service, domain, policy, store_dir, &path_hash, now).await
        && binding.nar_hash.as_slice() == nar_hash
    {
        return Some(binding);
    }

    // 2. Fallback: scan live `ns = "nix"` records under `state.read().await`
    //    and inspect payloads on demand (still zero NAR byte downloads!).
    let winners = service
        .scan_surface_records(domain, policy, NIX_NAMESPACE, b"", now)
        .await;
    for (rec, cosigners) in winners {
        let Some(meta) = NixBindingWalMeta::decode(&rec.val.metadata) else {
            continue;
        };
        let Ok(Some(payload_bytes)) = service
            .read_content_bytes_on_demand(domain, &meta.payload_content_ref)
            .await
        else {
            continue;
        };
        let Some(payload) = NixBindingPayload::decode(&payload_bytes) else {
            continue;
        };
        let Ok((_, facts)) = narinfo::read(store_dir, &payload.narinfo) else {
            continue;
        };
        if let Ok(mut cache) = service.inner.nix_nar_hash_cache.lock() {
            cache.put(
                (domain.clone(), facts.nar_hash.clone()),
                payload.store_path.hash.clone(),
            );
        }
        if facts.nar_hash.as_slice() == nar_hash {
            return Some(LiveNixBinding {
                payload,
                content_id: rec.val.content_id,
                nar_hash: facts.nar_hash,
                nar_size: facts.nar_size,
                writer_token_id: rec.val.writer_token_id,
                cosigner_token_ids: cosigners,
            });
        }
    }
    None
}

async fn is_referenced_live(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    store_dir: &[u8],
    hash: &[u8],
    now: u64,
) -> bool {
    let winners = service
        .scan_surface_records(domain, policy, NIX_NAMESPACE, b"", now)
        .await;
    for (rec, _) in winners {
        if rec.rkey.key.as_slice() == hash {
            continue;
        }
        let Some(meta) = NixBindingWalMeta::decode(&rec.val.metadata) else {
            continue;
        };
        let Ok(Some(payload_bytes)) = service
            .read_content_bytes_on_demand(domain, &meta.payload_content_ref)
            .await
        else {
            continue;
        };
        let Some(payload) = NixBindingPayload::decode(&payload_bytes) else {
            continue;
        };
        if narinfo::read(store_dir, &payload.narinfo)
            .is_ok_and(|(_, facts)| facts.references.iter().any(|r| r.hash.as_slice() == hash))
        {
            return true;
        }
    }
    false
}

/// Validates and prepares one Nix `(narinfo, nar)` commit, writing only the
/// new NAR + `NixBindingPayload` chunks via `StreamingPackWriter` and returning
/// the exact `WalEntry` + `ContentRef` to publish.
#[allow(clippy::too_many_arguments)]
async fn prepare_nix_commit(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    cfg: &NixConfig,
    text: &[u8],
    nar_bytes: &[u8],
    writer_token_id: Digest,
    cosigner_token_ids: &[Digest],
    pending_live: &BTreeMap<Vec<u8>, Digest>,
    pack_writer: &mut terrane_store::writer::StreamingPackWriter<crate::service::DynStore>,
    now: u64,
) -> Result<Option<(WalEntry, Vec<u8>, Digest, Vec<u8>)>, NixError> {
    let (_, facts, _) = nix::admit(cfg, text, nar_bytes)?;

    if pending_live.contains_key(&facts.path.hash) {
        return Ok(None);
    }

    let prior_lookup = service
        .lookup_surface_record_with_tombstone(domain, policy, NIX_NAMESPACE, &facts.path.hash, now)
        .await;
    if matches!(prior_lookup, SurfaceKeyLookup::Live(_, _)) {
        return Ok(None);
    }
    let attested_at = match prior_lookup {
        SurfaceKeyLookup::Tombstone { attested_at } => now.max(attested_at.saturating_add(1)),
        SurfaceKeyLookup::Absent | SurfaceKeyLookup::Live(_, _) => now,
    };

    // Check required references against live catalog + earlier entries in this batch.
    let mut dep_cids: BTreeMap<Vec<u8>, Digest> = BTreeMap::new();
    for rf in &facts.references {
        if *rf == facts.path {
            continue;
        }
        if let Some(&cid) = pending_live.get(&rf.hash) {
            dep_cids.insert(rf.hash.clone(), cid);
        } else if let Some((rec, _)) = service
            .lookup_surface_record(domain, policy, NIX_NAMESPACE, &rf.hash, now)
            .await
        {
            dep_cids.insert(rf.hash.clone(), rec.val.content_id);
        }
    }
    if let Some(base) = nix::missing(
        cfg,
        |h| h == facts.path.hash.as_slice() || dep_cids.contains_key(h),
        &facts,
    ) {
        return Err(NixError::MissingReference(base));
    }

    let cid = nix::nar_content_id(nar_bytes);
    let mut pinned_refs: Vec<(StorePath, Digest)> = Vec::with_capacity(facts.references.len());
    for rf in &facts.references {
        if *rf == facts.path {
            pinned_refs.push((rf.clone(), cid));
        } else if let Some(&dep_cid) = dep_cids.get(&rf.hash) {
            pinned_refs.push((rf.clone(), dep_cid));
        }
    }

    // Check active recalls BEFORE writing packs.
    let active_recalls = {
        let state = service.inner.state.read().await;
        state.active_recalls_for(domain, &service.inner.config)
    };
    let (nar_ref, _) = pack_writer
        .write_content_stream(std::io::Cursor::new(nar_bytes))
        .await
        .map_err(|_| NixError::NotCanonical)?;
    let payload = NixBindingPayload {
        store_path: facts.path.clone(),
        narinfo: text.to_vec(),
        refs: pinned_refs.clone(),
        nar_content_ref: nar_ref,
    };
    let payload_bytes = payload.encode().map_err(|_| NixError::NotCanonical)?;
    let (payload_ref, _) = pack_writer
        .write_content_stream(std::io::Cursor::new(&payload_bytes))
        .await
        .map_err(|_| NixError::NotCanonical)?;
    let meta_digest = nix::nix_binding_metadata_digest(&facts.path, text, &pinned_refs);
    let wal_meta = NixBindingWalMeta {
        payload_content_ref: payload_ref,
        nar_content_ref: nar_ref,
        metadata_digest: meta_digest,
    }
    .encode()
    .map_err(|_| NixError::NotCanonical)?;
    let wal_entry = WalEntry {
        ns: NIX_NAMESPACE.to_vec(),
        key: facts.path.hash.clone(),
        content_id: cid,
        metadata: wal_meta,
        attested_at,
        kind: EntryKind::Live,
    };
    let payload_hash = nix::binding_payload_digest(domain, &wal_entry);
    let recalled = active_recalls.entries.iter().any(|r| match &r.target {
        RecallTarget::UnsignedPayload(d) => *d == payload_hash,
        RecallTarget::ContentDigest(d) => *d == cid,
        RecallTarget::TokenId { id: tok, .. } => {
            *tok == writer_token_id || cosigner_token_ids.contains(tok)
        }
    });
    if recalled {
        return Err(NixError::Recalled);
    }

    Ok(Some((wal_entry, facts.path.hash, cid, facts.nar_hash)))
}

fn nix_error_status(err: &NixError) -> StatusCode {
    let code = nix::Response::Refused(err.clone()).status();
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST)
}

fn new_signatures_for_binding(cfg: &NixConfig, held: &Narinfo, uploaded: &Narinfo) -> Vec<Vec<u8>> {
    let had = narinfo::values(KEY_SIG, &held.lines);
    let offered = narinfo::values(KEY_SIG, &uploaded.lines);
    if narinfo::fingerprint(&cfg.store_dir, &uploaded.lines)
        == narinfo::fingerprint(&cfg.store_dir, &held.lines)
    {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for sig in offered {
            if !had.contains(&sig) && !out.iter().any(|existing| existing.as_slice() == sig) {
                out.push(sig);
            }
        }
        out
    } else {
        Vec::new()
    }
}

/// Handles one HTTP request routed to the Nix binary-cache surface.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_nix(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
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
) -> Response<Body> {
    let required_verb = match *method {
        Method::PUT | Method::DELETE => Verb::Commit,
        _ => Verb::Read,
    };

    let (active_recalls, nix_config, max_pack, nix_age) = {
        let state = service.inner.state.read().await;
        (
            state.active_recalls_for(&policy.domain, &service.inner.config),
            state.surfaces.nix_config.clone(),
            state.surfaces.max_pack,
            state.surfaces.effective_staging_age(SurfaceId::Nix),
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
        SurfaceId::Nix,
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

    let nix_method = match *method {
        Method::GET => nix::Method::Get,
        Method::HEAD => nix::Method::Head,
        Method::PUT => nix::Method::Put,
        Method::DELETE => nix::Method::Delete,
        _ => {
            return status_response(StatusCode::METHOD_NOT_ALLOWED, "text/plain", Vec::new());
        }
    };

    let Some(target) = nix::parse_target(raw_path.as_bytes()) else {
        let st = if matches!(nix_method, nix::Method::Get | nix::Method::Head) {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::METHOD_NOT_ALLOWED
        };
        return status_response(st, "text/plain", Vec::new());
    };

    let content_type = if raw_path == "/nix-cache-info" {
        "text/x-nix-cache-info"
    } else if raw_path.ends_with(".narinfo") {
        "text/x-nix-narinfo"
    } else {
        "application/x-nix-archive"
    };

    // --- READ PATH (strictly under `state.read().await`, streaming NARs) ---
    match (nix_method, &target) {
        (nix::Method::Get, nix::Target::CacheInfo) => {
            return status_response(StatusCode::OK, content_type, nix::cache_info(&nix_config));
        }
        (nix::Method::Head, nix::Target::CacheInfo) => {
            let len = nix::cache_info(&nix_config).len();
            let mut resp = status_response(StatusCode::OK, content_type, Vec::new());
            if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
                resp.headers_mut().insert(header::CONTENT_LENGTH, val);
            }
            return resp;
        }
        (nix::Method::Get | nix::Method::Head, nix::Target::Narinfo(hash)) => {
            let Some(binding) = load_live_nix_binding(
                service,
                &policy.domain,
                policy,
                &nix_config.store_dir,
                hash,
                now,
            )
            .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            let Some(parsed) = narinfo::parse(&binding.payload.narinfo) else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            let served = narinfo::serve(&parsed);
            if nix_method == nix::Method::Head {
                let mut resp = status_response(StatusCode::OK, content_type, Vec::new());
                if let Ok(val) = HeaderValue::from_str(&served.len().to_string()) {
                    resp.headers_mut().insert(header::CONTENT_LENGTH, val);
                }
                return resp;
            }
            return status_response(StatusCode::OK, content_type, served);
        }
        (
            nix::Method::Get | nix::Method::Head,
            nix::Target::Nar {
                nar_hash,
                compression,
            },
        ) => {
            if *compression != nix::Compression::None {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            }
            let Some(binding) = find_live_nar_binding(
                service,
                &policy.domain,
                policy,
                &nix_config.store_dir,
                nar_hash,
                now,
            )
            .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            if nix_method == nix::Method::Head {
                let Ok(Some(len)) = service
                    .content_len_on_demand(&policy.domain, &binding.payload.nar_content_ref)
                    .await
                else {
                    return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
                };
                if len != binding.nar_size {
                    return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
                }
                let mut resp = status_response(StatusCode::OK, content_type, Vec::new());
                if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
                    resp.headers_mut().insert(header::CONTENT_LENGTH, val);
                }
                return resp;
            }
            let Ok(Some((total_len, stream))) = service
                .read_content_stream_on_demand(&policy.domain, &binding.payload.nar_content_ref)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            if total_len != binding.nar_size {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            }
            return streaming_response(
                StatusCode::OK,
                content_type,
                total_len,
                Body::from_stream(stream),
            );
        }
        _ => {}
    }

    // --- WRITE PATH (PUT / DELETE) ---
    let writer_token_id = writer_out.as_ref().map_or(GENESIS_HASH, |w| w.token_id);

    match (nix_method, target) {
        (nix::Method::Delete, nix::Target::Narinfo(hash)) => {
            let Some((existing_rec, _)) = service
                .lookup_surface_record(&policy.domain, policy, NIX_NAMESPACE, &hash, now)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            if !nix_config.allow_dangling
                && is_referenced_live(
                    service,
                    &policy.domain,
                    policy,
                    &nix_config.store_dir,
                    &hash,
                    now,
                )
                .await
            {
                return status_response(StatusCode::CONFLICT, content_type, Vec::new());
            }
            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let tomb_at = now.max(existing_rec.val.attested_at.saturating_add(1));
            let tomb_entry = WalEntry {
                ns: NIX_NAMESPACE.to_vec(),
                key: hash,
                content_id: GENESIS_HASH,
                metadata: Vec::new(),
                attested_at: tomb_at,
                kind: EntryKind::Tombstone,
            };
            if service
                .publish_surface_delta(
                    &policy.domain,
                    &bundle,
                    &writer,
                    vec![tomb_entry],
                    Vec::new(),
                    now,
                )
                .await
                .is_err()
            {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            }
            status_response(StatusCode::OK, content_type, Vec::new())
        }

        (
            nix::Method::Put,
            nix::Target::Nar {
                nar_hash: file_hash,
                compression,
            },
        ) => {
            // Offload hashing, decompression (zstd/xz), and NAR canonicality
            // check onto Tokio's blocking thread pool.
            let body_owned = body.to_vec();
            let file_hash_owned = file_hash.clone();
            let verified_nar = tokio::task::spawn_blocking(move || {
                if base32::encode(&sha256_hash(&body_owned)) != file_hash_owned {
                    return Err(NixError::HashMismatch);
                }
                let decompressor = ProductionDecompressor::with_max_bytes(max_pack);
                let Some(nar) = decompressor.decompress(compression, &body_owned) else {
                    return Err(NixError::BadCompression);
                };
                if nar::parse(&nar).is_none() {
                    return Err(NixError::NotCanonical);
                }
                let nar_hash = base32::encode(&sha256_hash(&nar));
                Ok((nar_hash, nar))
            })
            .await;

            let (nar_hash, nar) = match verified_nar {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    return status_response(nix_error_status(&err), content_type, Vec::new());
                }
                Err(_) => return persistence_failure_response(SurfaceId::Nix, &policy.domain),
            };

            // Prune expired staging and check waiting narinfos for this `nar_hash`.
            let waiting: Vec<StagedInfo> = {
                let mut staging = service.inner.staging.lock().await;
                staging.prune_expired(now, |_| nix_age);
                staging
                    .nix_infos
                    .iter()
                    .filter(|item| nix::names(&nix_config, &nar_hash, &item.0))
                    .cloned()
                    .collect()
            };

            if waiting.is_empty() {
                if find_live_nar_binding(
                    service,
                    &policy.domain,
                    policy,
                    &nix_config.store_dir,
                    &nar_hash,
                    now,
                )
                .await
                .is_some()
                {
                    return status_response(StatusCode::OK, content_type, Vec::new());
                }
                let mut staging = service.inner.staging.lock().await;
                let already = staging
                    .nix_nars
                    .iter()
                    .any(|item| item.nar_hash == nar_hash);
                if !already && staging.nix_nars.len() >= nix_config.max_staged_nars {
                    return status_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        content_type,
                        Vec::new(),
                    );
                }
                let prev_ts = staging
                    .nix_nars
                    .iter()
                    .find(|item| item.nar_hash == nar_hash)
                    .map_or(now, |item| item.staged_at);
                let Ok(payload) = staging.payload_from_bytes("nix/nars", &nar_hash, nar) else {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                };
                staging.nix_nars.retain(|item| item.nar_hash != nar_hash);
                let staged = StagedNixNar {
                    nar_hash,
                    payload,
                    staged_at: prev_ts,
                    writer_token_id,
                };
                staging.persist_nix_nar(&staged);
                staging.nix_nars.insert(0, staged);
                return status_response(StatusCode::OK, content_type, Vec::new());
            }

            // Waiting narinfos exist: stream NAR + payloads through StreamingPackWriter
            // and settle any newly satisfied staged narinfos.
            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let mut pack_writer = service.open_surface_pack_writer(&policy.domain, writer.clone());
            let mut pending_entries: Vec<WalEntry> = Vec::new();
            let mut pending_live: BTreeMap<Vec<u8>, Digest> = BTreeMap::new();
            let mut committed_nar_hashes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

            let mut current_waiting = waiting;
            let mut settled_this_nar = false;
            for _ in 0..=current_waiting.len() {
                let mut kept = Vec::new();
                let mut progressed = false;
                for item in current_waiting {
                    match prepare_nix_commit(
                        service,
                        &policy.domain,
                        policy,
                        &nix_config,
                        &item.0,
                        &nar,
                        item.2,
                        &item.3,
                        &pending_live,
                        &mut pack_writer,
                        now,
                    )
                    .await
                    {
                        Ok(Some((entry, phash, cid, nhash))) => {
                            pending_live.insert(phash.clone(), cid);
                            committed_nar_hashes.push((nhash, phash));
                            pending_entries.push(entry);
                            settled_this_nar = true;
                            progressed = true;
                        }
                        Ok(None) => {
                            settled_this_nar = true;
                            progressed = true;
                        }
                        Err(NixError::MissingReference(_)) => kept.push(item),
                        Err(_) => {}
                    }
                }
                current_waiting = kept;
                if !progressed {
                    break;
                }
            }

            let nar_now_live = settled_this_nar
                || find_live_nar_binding(
                    service,
                    &policy.domain,
                    policy,
                    &nix_config.store_dir,
                    &nar_hash,
                    now,
                )
                .await
                .is_some();

            if !nar_now_live {
                let staging = service.inner.staging.lock().await;
                let already = staging
                    .nix_nars
                    .iter()
                    .any(|item| item.nar_hash == nar_hash);
                if !already && staging.nix_nars.len() >= nix_config.max_staged_nars {
                    return status_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        content_type,
                        Vec::new(),
                    );
                }
            }

            if !pending_entries.is_empty() {
                let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                };
                if service
                    .publish_surface_delta(
                        &policy.domain,
                        &bundle,
                        &writer,
                        pending_entries,
                        uploaded_packs,
                        now,
                    )
                    .await
                    .is_err()
                {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                }
                if let Ok(mut cache) = service.inner.nix_nar_hash_cache.lock() {
                    for (nh, ph) in committed_nar_hashes {
                        cache.put((policy.domain.clone(), nh), ph);
                    }
                }
            }

            // Update staging (keep remaining waiting infos + stage NAR if still uncommitted)
            // and run one more settle pass for any other staged infos unblocked by this commit.
            {
                let mut staging = service.inner.staging.lock().await;
                staging
                    .nix_infos
                    .retain(|item| !nix::names(&nix_config, &nar_hash, &item.0));
                staging.nix_infos.extend(current_waiting);
                staging.persist_nix_infos();
                if !nar_now_live {
                    let prev_ts = staging
                        .nix_nars
                        .iter()
                        .find(|item| item.nar_hash == nar_hash)
                        .map_or(now, |item| item.staged_at);
                    if let Ok(payload) = staging.payload_from_bytes("nix/nars", &nar_hash, nar) {
                        staging.nix_nars.retain(|item| item.nar_hash != nar_hash);
                        let staged = StagedNixNar {
                            nar_hash: nar_hash.clone(),
                            payload,
                            staged_at: prev_ts,
                            writer_token_id,
                        };
                        staging.persist_nix_nar(&staged);
                        staging.nix_nars.insert(0, staged);
                    }
                } else {
                    staging.nix_nars.retain(|item| item.nar_hash != nar_hash);
                    staging.remove_nix_nar_disk(&nar_hash);
                }
            }
            settle_remaining_staged(service, &policy.domain, policy, &nix_config, now).await;

            status_response(StatusCode::OK, content_type, Vec::new())
        }

        (nix::Method::Put, nix::Target::Narinfo(hash)) => {
            let (uploaded, facts) = match narinfo::read(&nix_config.store_dir, body) {
                Ok(pair) => pair,
                Err(problem) => {
                    return status_response(
                        nix_error_status(&NixError::Narinfo(problem)),
                        content_type,
                        Vec::new(),
                    );
                }
            };
            if facts.path.hash != hash {
                return status_response(StatusCode::BAD_REQUEST, content_type, Vec::new());
            }
            if !narinfo::values(KEY_SIG, &uploaded.lines)
                .into_iter()
                .all(|sig| narinfo::valid_signature(&sig))
            {
                return status_response(StatusCode::BAD_REQUEST, content_type, Vec::new());
            }

            // Check if already live (and possibly adding new co-signatures).
            if let Some(held) = load_live_nix_binding(
                service,
                &policy.domain,
                policy,
                &nix_config.store_dir,
                &hash,
                now,
            )
            .await
            {
                if let Ok((held_info, _)) =
                    narinfo::read(&nix_config.store_dir, &held.payload.narinfo)
                {
                    let new_sigs = new_signatures_for_binding(&nix_config, &held_info, &uploaded);
                    if !new_sigs.is_empty() {
                        if active_recalls.is_token_revoked(writer_token_id) {
                            return status_response(StatusCode::GONE, content_type, Vec::new());
                        }
                        let mut updated_info = held_info;
                        for sig in &new_sigs {
                            updated_info = narinfo::add_signature(&updated_info, sig);
                        }
                        let new_text = updated_info.text.clone();
                        let Ok((bundle, writer)) = service
                            .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                            .await
                        else {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        };
                        let mut pack_writer =
                            service.open_surface_pack_writer(&policy.domain, writer.clone());
                        let new_payload = NixBindingPayload {
                            store_path: held.payload.store_path.clone(),
                            narinfo: new_text.clone(),
                            refs: held.payload.refs.clone(),
                            nar_content_ref: held.payload.nar_content_ref,
                        };
                        let Ok(payload_bytes) = new_payload.encode() else {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        };
                        let Ok((payload_ref, _)) = pack_writer
                            .write_content_stream(std::io::Cursor::new(&payload_bytes))
                            .await
                        else {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        };
                        let meta_digest = nix::nix_binding_metadata_digest(
                            &held.payload.store_path,
                            &new_text,
                            &held.payload.refs,
                        );
                        let Ok(wal_meta) = (NixBindingWalMeta {
                            payload_content_ref: payload_ref,
                            nar_content_ref: held.payload.nar_content_ref,
                            metadata_digest: meta_digest,
                        })
                        .encode() else {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        };
                        let wal_entry = WalEntry {
                            ns: NIX_NAMESPACE.to_vec(),
                            key: held.payload.store_path.hash.clone(),
                            content_id: held.content_id,
                            metadata: wal_meta,
                            attested_at: now,
                            kind: EntryKind::Live,
                        };
                        let ph = nix::binding_payload_digest(&policy.domain, &wal_entry);
                        let recalled = active_recalls.entries.iter().any(|r| match &r.target {
                            RecallTarget::UnsignedPayload(d) => *d == ph,
                            RecallTarget::ContentDigest(d) => *d == held.content_id,
                            RecallTarget::TokenId { id: tok, .. } => {
                                *tok == held.writer_token_id
                                    || *tok == writer_token_id
                                    || held.cosigner_token_ids.contains(tok)
                            }
                        });
                        if recalled {
                            return status_response(StatusCode::GONE, content_type, Vec::new());
                        }
                        let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        };
                        if service
                            .publish_surface_delta(
                                &policy.domain,
                                &bundle,
                                &writer,
                                vec![wal_entry],
                                uploaded_packs,
                                now,
                            )
                            .await
                            .is_err()
                        {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        }
                    }
                }
                return status_response(StatusCode::OK, content_type, Vec::new());
            }

            // Look for matching staged NAR or already-live NAR with same `NarHash`.
            let staged_nar_bytes = {
                let mut staging = service.inner.staging.lock().await;
                staging.prune_expired(now, |_| nix_age);
                staging
                    .nix_nars
                    .iter()
                    .find(|item| item.nar_hash == facts.nar_hash)
                    .and_then(|item| item.payload.read_all().ok())
            };
            let existing_nar = if let Some(bytes) = staged_nar_bytes {
                Some(bytes)
            } else if let Some(live_nar) = find_live_nar_binding(
                service,
                &policy.domain,
                policy,
                &nix_config.store_dir,
                &facts.nar_hash,
                now,
            )
            .await
            {
                service
                    .read_content_bytes_on_demand(&policy.domain, &live_nar.payload.nar_content_ref)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };

            match existing_nar {
                Some(nar_bytes) => {
                    let Ok((bundle, writer)) = service
                        .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                        .await
                    else {
                        return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                    };
                    let mut pack_writer =
                        service.open_surface_pack_writer(&policy.domain, writer.clone());
                    let pending_live = BTreeMap::new();
                    match prepare_nix_commit(
                        service,
                        &policy.domain,
                        policy,
                        &nix_config,
                        body,
                        &nar_bytes,
                        writer_token_id,
                        &[],
                        &pending_live,
                        &mut pack_writer,
                        now,
                    )
                    .await
                    {
                        Ok(Some((entry, phash, _cid, nhash))) => {
                            let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                                return persistence_failure_response(
                                    SurfaceId::Nix,
                                    &policy.domain,
                                );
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
                                return persistence_failure_response(
                                    SurfaceId::Nix,
                                    &policy.domain,
                                );
                            }
                            if let Ok(mut cache) = service.inner.nix_nar_hash_cache.lock() {
                                cache.put((policy.domain.clone(), nhash.clone()), phash);
                            }
                            {
                                let mut staging = service.inner.staging.lock().await;
                                staging.nix_nars.retain(|item| item.nar_hash != nhash);
                                staging.remove_nix_nar_disk(&nhash);
                            }
                            settle_remaining_staged(
                                service,
                                &policy.domain,
                                policy,
                                &nix_config,
                                now,
                            )
                            .await;
                            status_response(StatusCode::OK, content_type, Vec::new())
                        }
                        Ok(None) => status_response(StatusCode::OK, content_type, Vec::new()),
                        Err(err) => {
                            status_response(nix_error_status(&err), content_type, Vec::new())
                        }
                    }
                }
                None => {
                    let mut staging = service.inner.staging.lock().await;
                    if nix::can_stage_info(&nix_config, &staging.nix_infos, body) {
                        staging.nix_infos = nix::stage_info(
                            &nix_config,
                            &staging.nix_infos,
                            body.to_vec(),
                            now,
                            writer_token_id,
                        );
                        staging.persist_nix_infos();
                        status_response(StatusCode::OK, content_type, Vec::new())
                    } else {
                        status_response(StatusCode::TOO_MANY_REQUESTS, content_type, Vec::new())
                    }
                }
            }
        }
        _ => status_response(StatusCode::METHOD_NOT_ALLOWED, content_type, Vec::new()),
    }
}

/// Attempts to commit any previously staged narinfos whose references or NAR
/// became satisfied by the commit that just completed.
async fn settle_remaining_staged(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    nix_config: &NixConfig,
    now: u64,
) {
    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Nix, domain, now)
        .await
    else {
        return;
    };

    loop {
        let candidates: Vec<(StagedInfo, Vec<u8>, Vec<u8>)> = {
            let staging = service.inner.staging.lock().await;
            if staging.nix_infos.is_empty() {
                return;
            }
            let mut list = Vec::new();
            for info in &staging.nix_infos {
                if let Ok((_, facts)) = narinfo::read(&nix_config.store_dir, &info.0)
                    && let Some(staged_nar) = staging
                        .nix_nars
                        .iter()
                        .find(|n| n.nar_hash == facts.nar_hash)
                    && let Ok(bytes) = staged_nar.payload.read_all()
                {
                    list.push((info.clone(), facts.nar_hash, bytes));
                }
            }
            list
        };
        if candidates.is_empty() {
            return;
        }

        let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
        let mut entries = Vec::new();
        let mut pending_live = BTreeMap::new();
        let mut committed_infos: Vec<Vec<u8>> = Vec::new();
        let mut committed_nar_hashes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        for (info, _nhash, nar_bytes) in candidates {
            match prepare_nix_commit(
                service,
                domain,
                policy,
                nix_config,
                &info.0,
                &nar_bytes,
                info.2,
                &info.3,
                &pending_live,
                &mut pack_writer,
                now,
            )
            .await
            {
                Ok(Some((entry, phash, cid, nh))) => {
                    pending_live.insert(phash.clone(), cid);
                    committed_nar_hashes.push((nh, phash));
                    committed_infos.push(info.0);
                    entries.push(entry);
                }
                Ok(None) => committed_infos.push(info.0),
                Err(NixError::MissingReference(_)) => {}
                Err(_) => committed_infos.push(info.0),
            }
        }

        if entries.is_empty() && committed_infos.is_empty() {
            return;
        }

        if !entries.is_empty() {
            let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                return;
            };
            if service
                .publish_surface_delta(domain, &bundle, &writer, entries, uploaded_packs, now)
                .await
                .is_err()
            {
                return;
            }
            if let Ok(mut cache) = service.inner.nix_nar_hash_cache.lock() {
                for (nh, ph) in &committed_nar_hashes {
                    cache.put((domain.clone(), nh.clone()), ph.clone());
                }
            }
        }

        let mut staging = service.inner.staging.lock().await;
        staging
            .nix_infos
            .retain(|item| !committed_infos.iter().any(|c| c == &item.0));
        staging.persist_nix_infos();
        for (nh, _) in &committed_nar_hashes {
            staging.nix_nars.retain(|n| &n.nar_hash != nh);
            staging.remove_nix_nar_disk(nh);
        }
    }
}
