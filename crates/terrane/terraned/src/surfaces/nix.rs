//! Zero-hydration Nix binary-cache HTTP surface adapter for `terraned`.
//!
//! Reads execute strictly under shared `state.read().await` locks with
//! on-demand catalog lookups and streaming `Body::from_stream` NAR downloads
//! (supporting both Zstandard-compressed `/nar/<hash>.nar.zst` advertised on
//! `.narinfo` and uncompressed `/nar/<hash>.nar`, plus `/realisations/*.doi`
//! and `/log/*.drv`).
//!
//! Writes stream incoming `.nar` / `.nar.zst` / `.nar.xz` payloads directly
//! from disk-backed temp files through `decompress_nar_stream` ->
//! `validate_nar_stream` -> `StreamingPackWriter` with bounded RAM (lifting
//! both the 128 MiB upload buffer cap and the 512 MiB decompressed NAR cap)
//! and publish exact `ns = "nix"` WAL deltas without hydrating full surface
//! state.

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};
use terrane_authz::Verb;
use terrane_catalog::{EntryKind, GENESIS_HASH, RecallTarget, WalEntry};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::sha256_hash;
use terrane_format::domain::Domain;
use terrane_nar::base32;
use terrane_nar::nar;
use terrane_nar::narinfo::{self, KEY_SIG, Narinfo};
use terrane_nar::store_path::{HASH_LENGTH, StorePath};
use terrane_store::error::StoreError;
use terrane_surfaces::nix::{
    self, Config as NixConfig, NAR_CONTENT_DOMAIN, NIX_LOG_DOMAIN, NIX_NAMESPACE,
    NIX_REALISATION_DOMAIN, NixAuxMeta, NixBindingPayload, NixBindingWalMeta, NixError, StagedInfo,
    decompress_nar_stream, log_key, nix_aux_content_id, realisation_key, valid_log_name,
    valid_realisation_id,
};

use crate::service::{SurfaceKeyLookup, TerranedService};

use super::auth::{
    SurfaceAuthContext, auth_error_http_for_policy, check_auth, set_header, status_response,
    streaming_response,
};
use super::staging::{StagedNixNar, StagedPayload};
use super::{
    StreamedUploadFile, SurfaceExposurePolicy, SurfaceId, SurfaceWriter,
    persistence_failure_response, record_auth_error_metric,
};

/// Deterministic single-threaded Zstandard compression level used when serving
/// `.narinfo` (`Compression: zstd`) and streaming `/nar/<nar-hash>.nar.zst`.
const NIX_ZSTD_LEVEL: i32 = 3;

/// Validated metadata for a NAR archive ready to commit without buffering the
/// whole archive in RAM.
struct ValidatedNar {
    nar_hash: Vec<u8>,
    nar_size: u64,
    content_id: Digest,
}

/// Reader wrapper that hashes every byte passed through `validate_nar_stream`
/// into a domain-separated BLAKE3 `nar_content_id` in the same single pass.
struct DomainBlake3Reader<R> {
    inner: R,
    hasher: blake3::Hasher,
}

impl<R: io::Read> DomainBlake3Reader<R> {
    fn new(inner: R, domain_tag: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain_tag);
        hasher.update(&[0u8]);
        Self { inner, hasher }
    }

    fn finalize_digest(self) -> Digest {
        Digest::new(*self.hasher.finalize().as_bytes())
    }
}

impl<R: io::Read> io::Read for DomainBlake3Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

struct Sha256CountingWriter {
    sha256: Sha256,
    written: u64,
}

impl Sha256CountingWriter {
    fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            written: 0,
        }
    }

    fn finish(self) -> (Vec<u8>, u64) {
        let digest: [u8; 32] = self.sha256.finalize().into();
        (base32::encode(&digest), self.written)
    }
}

impl io::Write for Sha256CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sha256.update(buf);
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChannelChunkWriter {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, StoreError>>,
}

impl io::Write for ChannelChunkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const fn content_ref_digest(cref: &ContentRef) -> Digest {
    match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    }
}

/// Computes or retrieves from bounded LRU cache the deterministic Zstandard
/// `(file_hash_b32, file_size)` for the NAR stored at `nar_ref` using
/// `O(1 chunk)` streaming memory.
async fn compute_or_cache_zstd_meta(
    service: &TerranedService,
    domain: &Domain,
    nar_ref: &ContentRef,
) -> Option<(Vec<u8>, u64)> {
    let cache_key = content_ref_digest(nar_ref);
    if let Ok(mut cache) = service.inner.nix_zstd_meta_cache.lock()
        && let Some(hit) = cache.get(&cache_key)
    {
        return Some(hit.clone());
    }

    let (_, mut stream) = service
        .read_content_stream_on_demand(domain, nar_ref)
        .await
        .ok()??;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(4);
    let encode_handle = tokio::task::spawn_blocking(move || -> Option<(Vec<u8>, u64)> {
        let mut encoder =
            zstd::stream::write::Encoder::new(Sha256CountingWriter::new(), NIX_ZSTD_LEVEL).ok()?;
        while let Some(chunk) = rx.blocking_recv() {
            encoder.write_all(&chunk).ok()?;
        }
        let writer = encoder.finish().ok()?;
        Some(writer.finish())
    });

    while let Some(item) = stream.next().await {
        let Ok(chunk) = item else {
            drop(tx);
            let _ = encode_handle.await;
            return None;
        };
        if tx.send(chunk).await.is_err() {
            break;
        }
    }
    drop(tx);

    let meta = encode_handle.await.ok()??;
    if let Ok(mut cache) = service.inner.nix_zstd_meta_cache.lock() {
        cache.put(cache_key, meta.clone());
    }
    Some(meta)
}

/// Streams a stored uncompressed NAR as deterministic Zstandard frames via
/// `zstd::stream::write::Encoder` with bounded `O(1 chunk)` RAM.
async fn stream_nar_as_zstd(
    service: &TerranedService,
    domain: &Domain,
    nar_ref: &ContentRef,
) -> Option<Body> {
    let (_, mut raw_stream) = service
        .read_content_stream_on_demand(domain, nar_ref)
        .await
        .ok()??;
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Bytes>(4);
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Bytes, StoreError>>(4);

    // Pump raw NAR chunks from the on-demand chunk stream into the encoder task.
    let err_tx = out_tx.clone();
    tokio::spawn(async move {
        while let Some(item) = raw_stream.next().await {
            match item {
                Ok(chunk) => {
                    if in_tx.send(chunk).await.is_err() {
                        return;
                    }
                }
                Err(err) => {
                    let _ = err_tx.send(Err(err)).await;
                    return;
                }
            }
        }
    });

    // Compress chunks on Tokio's blocking pool without buffering the full NAR.
    tokio::task::spawn_blocking(move || {
        let writer = ChannelChunkWriter { tx: out_tx.clone() };
        let Ok(mut encoder) = zstd::stream::write::Encoder::new(writer, NIX_ZSTD_LEVEL) else {
            let _ = out_tx.blocking_send(Err(StoreError::InvalidResponse {
                message: "failed to initialize zstd encoder".to_owned(),
            }));
            return;
        };
        while let Some(chunk) = in_rx.blocking_recv() {
            if encoder.write_all(&chunk).is_err() {
                return;
            }
        }
        if let Err(err) = encoder.finish() {
            let _ = out_tx.blocking_send(Err(StoreError::Io(err)));
        }
    });

    let stream = futures_util::stream::unfold(out_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Some(Body::from_stream(stream))
}

/// Validates a staged NAR payload via single-pass streaming `validate_nar_stream`
/// (with `O(depth)` memory, never reading whole multi-GiB files into RAM).
async fn validate_staged_nar_streaming(payload: &StagedPayload) -> Result<ValidatedNar, NixError> {
    match payload {
        StagedPayload::Memory(bytes) => {
            let owned = bytes.clone();
            tokio::task::spawn_blocking(move || {
                let mut reader =
                    DomainBlake3Reader::new(io::Cursor::new(&owned), NAR_CONTENT_DOMAIN);
                let summary =
                    nar::validate_nar_stream(&mut reader).map_err(|_| NixError::NotCanonical)?;
                let content_id = reader.finalize_digest();
                Ok(ValidatedNar {
                    nar_hash: base32::encode(&summary.sha256),
                    nar_size: summary.size,
                    content_id,
                })
            })
            .await
            .map_err(|_| NixError::NotCanonical)?
        }
        StagedPayload::File { path, .. } => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || validate_nar_file_sync(&path))
                .await
                .map_err(|_| NixError::NotCanonical)?
        }
    }
}

fn validate_nar_file_sync(path: &Path) -> Result<ValidatedNar, NixError> {
    let file = std::fs::File::open(path).map_err(|_| NixError::NotCanonical)?;
    let mut reader = DomainBlake3Reader::new(io::BufReader::new(file), NAR_CONTENT_DOMAIN);
    let summary = nar::validate_nar_stream(&mut reader).map_err(|_| NixError::NotCanonical)?;
    let content_id = reader.finalize_digest();
    Ok(ValidatedNar {
        nar_hash: base32::encode(&summary.sha256),
        nar_size: summary.size,
        content_id,
    })
}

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

    // 2. Fallback: scan live `ns = "nix"` store-path records under `state.read().await`
    //    (skipping disjoint `r/` realisations and `l/` build logs).
    let winners = service
        .scan_surface_records(domain, policy, NIX_NAMESPACE, b"", now)
        .await;
    for (rec, cosigners) in winners {
        if rec.rkey.key.len() != HASH_LENGTH {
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
        if rec.rkey.key.len() != HASH_LENGTH || rec.rkey.key.as_slice() == hash {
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

enum NarSource<'a> {
    /// Already-staged payload on disk or in memory (streamed without full RAM copy).
    Staged(&'a StagedPayload, &'a ValidatedNar),
    /// Existing live NAR already stored in `TRNPACK` (reuses `nar_content_ref` with zero re-upload).
    ExistingLive {
        nar_ref: ContentRef,
        nar_hash: &'a [u8],
        nar_size: u64,
        content_id: Digest,
    },
}

/// Validates and prepares one Nix `(narinfo, nar)` commit, streaming the NAR
/// payload through `StreamingPackWriter` without loading large NARs into RAM.
#[allow(clippy::too_many_arguments)]
async fn prepare_nix_commit(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    cfg: &NixConfig,
    text: &[u8],
    nar_source: NarSource<'_>,
    writer_token_id: Digest,
    cosigner_token_ids: &[Digest],
    pending_live: &BTreeMap<Vec<u8>, Digest>,
    pack_writer: &mut terrane_store::writer::StreamingPackWriter<crate::service::DynStore>,
    now: u64,
) -> Result<Option<(WalEntry, Vec<u8>, Digest, Vec<u8>)>, NixError> {
    let (info, facts) = narinfo::read(&cfg.store_dir, text).map_err(NixError::Narinfo)?;
    if !narinfo::values(KEY_SIG, &info.lines)
        .into_iter()
        .all(|sig| narinfo::valid_signature(&sig))
    {
        return Err(NixError::BadSignature);
    }

    let (actual_hash, actual_size, cid) = match &nar_source {
        NarSource::Staged(_, v) => (v.nar_hash.as_slice(), v.nar_size, v.content_id),
        NarSource::ExistingLive {
            nar_hash,
            nar_size,
            content_id,
            ..
        } => (*nar_hash, *nar_size, *content_id),
    };
    if actual_hash != facts.nar_hash.as_slice() {
        return Err(NixError::HashMismatch);
    }
    if actual_size != facts.nar_size {
        return Err(NixError::SizeMismatch);
    }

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
        if let Some(&dep_cid) = pending_live.get(&rf.hash) {
            dep_cids.insert(rf.hash.clone(), dep_cid);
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

    let mut pinned_refs: Vec<(StorePath, Digest)> = Vec::with_capacity(facts.references.len());
    for rf in &facts.references {
        if *rf == facts.path {
            pinned_refs.push((rf.clone(), cid));
        } else if let Some(&dep_cid) = dep_cids.get(&rf.hash) {
            pinned_refs.push((rf.clone(), dep_cid));
        }
    }

    let active_recalls = {
        let state = service.inner.state.read().await;
        state.active_recalls_for(domain, &service.inner.config)
    };

    let nar_ref = match nar_source {
        NarSource::Staged(payload, _) => {
            let reader = payload
                .open_async_reader()
                .await
                .map_err(|_| NixError::NotCanonical)?;
            let (cref, _) = pack_writer
                .write_content_stream(reader)
                .await
                .map_err(|_| NixError::NotCanonical)?;
            cref
        }
        NarSource::ExistingLive { nar_ref, .. } => nar_ref,
    };

    // Sign the canonical Nix fingerprint server-side when the writable gateway
    // is configured with a Nix Ed25519 signing key, avoiding duplicate identical
    // `Sig:` lines if the uploader already submitted the same signature.
    let final_narinfo_bytes = if let Some(signing_key) = &service.inner.config.nix_signing_key {
        let fp = narinfo::fingerprint(&cfg.store_dir, &info.lines).ok_or(NixError::NotCanonical)?;
        let sig = signing_key.sign_narinfo_fingerprint(&fp);
        let existing_sigs = narinfo::values(KEY_SIG, &info.lines);
        if existing_sigs.iter().any(|existing| existing == &sig) {
            info.text.clone()
        } else {
            narinfo::add_signature(&info, &sig).text
        }
    } else {
        text.to_vec()
    };

    let payload = NixBindingPayload {
        store_path: facts.path.clone(),
        narinfo: final_narinfo_bytes.clone(),
        refs: pinned_refs.clone(),
        nar_content_ref: nar_ref,
    };
    let payload_bytes = payload.encode().map_err(|_| NixError::NotCanonical)?;
    let (payload_ref, _) = pack_writer
        .write_content_stream(io::Cursor::new(&payload_bytes))
        .await
        .map_err(|_| NixError::NotCanonical)?;
    let meta_digest =
        nix::nix_binding_metadata_digest(&facts.path, &final_narinfo_bytes, &pinned_refs);
    let ref_hashes: Vec<Vec<u8>> = pinned_refs.iter().map(|(rp, _)| rp.hash.clone()).collect();
    let wal_meta = nix::encode_nix_wal_meta_with_details(
        &NixBindingWalMeta {
            payload_content_ref: payload_ref,
            nar_content_ref: nar_ref,
            metadata_digest: meta_digest,
        },
        facts.nar_size,
        &ref_hashes,
    )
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

/// Handles `GET` / `HEAD` / `PUT /realisations/<drv-output-id>.doi`.
async fn handle_nix_realisation(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    raw_path: &str,
    body: &[u8],
    now: u64,
) -> Response<Body> {
    let content_type = "application/json";
    let Some(id_str) = raw_path
        .strip_prefix("/realisations/")
        .and_then(|rest| rest.strip_suffix(".doi"))
    else {
        return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
    };
    if !valid_realisation_id(id_str.as_bytes()) {
        let st = if matches!(*method, Method::GET | Method::HEAD) {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::BAD_REQUEST
        };
        return status_response(st, content_type, Vec::new());
    }
    let key = realisation_key(id_str.as_bytes());

    match *method {
        Method::GET | Method::HEAD => {
            let Some((rec, _)) = service
                .lookup_surface_record(&policy.domain, policy, NIX_NAMESPACE, &key, now)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            let Some(meta) = NixAuxMeta::decode(&rec.val.metadata) else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            if *method == Method::HEAD {
                let mut resp = status_response(StatusCode::OK, content_type, Vec::new());
                set_header(&mut resp, header::CONTENT_LENGTH, &meta.size.to_string());
                return resp;
            }
            let Ok(Some((total_len, stream))) = service
                .read_content_stream_on_demand(&policy.domain, &meta.content_ref)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            streaming_response(
                StatusCode::OK,
                content_type,
                total_len,
                Body::from_stream(stream),
            )
        }
        Method::PUT => {
            // Verify `.doi` realisation body is valid JSON object.
            if !serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|val| val.is_object()) {
                return status_response(StatusCode::BAD_REQUEST, content_type, Vec::new());
            }
            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let mut pack_writer = service.open_surface_pack_writer(&policy.domain, writer.clone());
            let Ok((cref, total_size)) = pack_writer
                .write_content_stream(io::Cursor::new(body))
                .await
            else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let Ok(meta_bytes) = (NixAuxMeta {
                size: total_size,
                content_ref: cref,
                content_encoding: None,
            })
            .encode() else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let attested_at = match service
                .lookup_surface_record_with_tombstone(
                    &policy.domain,
                    policy,
                    NIX_NAMESPACE,
                    &key,
                    now,
                )
                .await
            {
                SurfaceKeyLookup::Live(rec, _) => now.max(rec.val.attested_at.saturating_add(1)),
                SurfaceKeyLookup::Tombstone { attested_at } => {
                    now.max(attested_at.saturating_add(1))
                }
                SurfaceKeyLookup::Absent => now,
            };
            let entry = WalEntry {
                ns: NIX_NAMESPACE.to_vec(),
                key,
                content_id: nix_aux_content_id(NIX_REALISATION_DOMAIN, body),
                metadata: meta_bytes,
                attested_at,
                kind: EntryKind::Live,
            };
            let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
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
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            }
            status_response(StatusCode::OK, content_type, Vec::new())
        }
        _ => status_response(StatusCode::METHOD_NOT_ALLOWED, content_type, Vec::new()),
    }
}

/// Handles `GET` / `HEAD` / `PUT /log/<drv-name>.drv`.
#[allow(clippy::too_many_arguments)]
async fn handle_nix_log(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    raw_path: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    now: u64,
) -> Response<Body> {
    let content_type = "text/plain; charset=utf-8";
    let Some(drv_name) = raw_path.strip_prefix("/log/") else {
        return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
    };
    if !valid_log_name(drv_name.as_bytes()) {
        let st = if matches!(*method, Method::GET | Method::HEAD) {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::BAD_REQUEST
        };
        return status_response(st, content_type, Vec::new());
    }
    let key = log_key(drv_name.as_bytes());

    match *method {
        Method::GET | Method::HEAD => {
            let Some((rec, _)) = service
                .lookup_surface_record(&policy.domain, policy, NIX_NAMESPACE, &key, now)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            let Some(meta) = NixAuxMeta::decode(&rec.val.metadata) else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            if *method == Method::HEAD {
                let mut resp = status_response(StatusCode::OK, content_type, Vec::new());
                set_header(&mut resp, header::CONTENT_LENGTH, &meta.size.to_string());
                if let Some(enc) = meta.content_encoding.as_deref()
                    && let Ok(enc_str) = std::str::from_utf8(enc)
                {
                    set_header(&mut resp, header::CONTENT_ENCODING, enc_str);
                }
                return resp;
            }
            let Ok(Some((total_len, stream))) = service
                .read_content_stream_on_demand(&policy.domain, &meta.content_ref)
                .await
            else {
                return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
            };
            let mut resp = streaming_response(
                StatusCode::OK,
                content_type,
                total_len,
                Body::from_stream(stream),
            );
            if let Some(enc) = meta.content_encoding.as_deref()
                && let Ok(enc_str) = std::str::from_utf8(enc)
            {
                set_header(&mut resp, header::CONTENT_ENCODING, enc_str);
            }
            resp
        }
        Method::PUT => {
            let content_encoding = headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 32)
                .map(|s| s.as_bytes().to_vec());

            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let mut pack_writer = service.open_surface_pack_writer(&policy.domain, writer.clone());

            let (cref, total_size, content_id) = if let Some(sf) = streamed_body {
                let path = sf.file.path().to_path_buf();
                let cid_res = tokio::task::spawn_blocking(move || -> io::Result<Digest> {
                    let mut file = std::fs::File::open(&path)?;
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(NIX_LOG_DOMAIN);
                    hasher.update(&[0u8]);
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Ok(Digest::new(*hasher.finalize().as_bytes()))
                })
                .await;
                let Ok(Ok(cid)) = cid_res else {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                };
                let Ok(async_file) = tokio::fs::File::open(sf.file.path()).await else {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                };
                let Ok((cref, total_size)) = pack_writer.write_content_stream(async_file).await
                else {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                };
                (cref, total_size, cid)
            } else {
                let cid = nix_aux_content_id(NIX_LOG_DOMAIN, body);
                let Ok((cref, total_size)) = pack_writer
                    .write_content_stream(io::Cursor::new(body))
                    .await
                else {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                };
                (cref, total_size, cid)
            };

            let Ok(meta_bytes) = (NixAuxMeta {
                size: total_size,
                content_ref: cref,
                content_encoding,
            })
            .encode() else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            };
            let attested_at = match service
                .lookup_surface_record_with_tombstone(
                    &policy.domain,
                    policy,
                    NIX_NAMESPACE,
                    &key,
                    now,
                )
                .await
            {
                SurfaceKeyLookup::Live(rec, _) => now.max(rec.val.attested_at.saturating_add(1)),
                SurfaceKeyLookup::Tombstone { attested_at } => {
                    now.max(attested_at.saturating_add(1))
                }
                SurfaceKeyLookup::Absent => now,
            };
            let entry = WalEntry {
                ns: NIX_NAMESPACE.to_vec(),
                key,
                content_id,
                metadata: meta_bytes,
                attested_at,
                kind: EntryKind::Live,
            };
            let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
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
                return persistence_failure_response(SurfaceId::Nix, &policy.domain);
            }
            status_response(StatusCode::OK, content_type, Vec::new())
        }
        _ => status_response(StatusCode::METHOD_NOT_ALLOWED, content_type, Vec::new()),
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
    streamed_body: Option<StreamedUploadFile>,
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

    let (active_recalls, nix_config, nix_age) = {
        let state = service.inner.state.read().await;
        (
            state.active_recalls_for(&policy.domain, &service.inner.config),
            state.surfaces.nix_config.clone(),
            state.surfaces.effective_staging_age(SurfaceId::Nix),
        )
    };
    let upload_limit = service.effective_surface_upload_limit();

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

    // Content-addressed Nix realisations (`/realisations/<drv-output-id>.doi`)
    // and build logs (`/log/<drv-name>.drv`).
    if raw_path.starts_with("/realisations/") {
        return handle_nix_realisation(service, policy, method, raw_path, body, now).await;
    }
    if raw_path.starts_with("/log/") {
        return handle_nix_log(
            service,
            policy,
            method,
            raw_path,
            headers,
            body,
            streamed_body,
            now,
        )
        .await;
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
            let served = match compute_or_cache_zstd_meta(
                service,
                &policy.domain,
                &binding.payload.nar_content_ref,
            )
            .await
            {
                Some((file_hash_b32, file_size)) => {
                    narinfo::serve_zstd(&parsed, &file_hash_b32, file_size)
                }
                None => narinfo::serve(&parsed),
            };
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
            if !matches!(
                *compression,
                nix::Compression::None | nix::Compression::Zstd
            ) {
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

            if *compression == nix::Compression::Zstd {
                let Some((_file_hash_b32, zst_len)) = compute_or_cache_zstd_meta(
                    service,
                    &policy.domain,
                    &binding.payload.nar_content_ref,
                )
                .await
                else {
                    return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
                };
                if nix_method == nix::Method::Head {
                    let mut resp = status_response(StatusCode::OK, content_type, Vec::new());
                    set_header(&mut resp, header::CONTENT_LENGTH, &zst_len.to_string());
                    return resp;
                }
                let Some(zstd_body) =
                    stream_nar_as_zstd(service, &policy.domain, &binding.payload.nar_content_ref)
                        .await
                else {
                    return status_response(StatusCode::NOT_FOUND, content_type, Vec::new());
                };
                return streaming_response(StatusCode::OK, content_type, zst_len, zstd_body);
            }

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
            // Stream-verify wire SHA-256, decompress directly to a disk-backed
            // temp file via `decompress_nar_stream` (no 128 MiB / 512 MiB cap),
            // and validate canonical NAR framing via single-pass `validate_nar_stream`!
            let staging_dir = service.inner.config.staging_dir.clone();
            let file_hash_owned = file_hash.clone();
            let body_fallback = if streamed_body.is_none() {
                Some(body.to_vec())
            } else {
                None
            };
            let verified_res = tokio::task::spawn_blocking(
                move || -> Result<(ValidatedNar, tempfile::NamedTempFile), NixError> {
                    let wire_file = match streamed_body {
                        Some(sf) => {
                            if base32::encode(&sf.sha256) != file_hash_owned {
                                return Err(NixError::HashMismatch);
                            }
                            sf.file
                        }
                        None => {
                            let bytes = body_fallback.unwrap_or_default();
                            if base32::encode(&sha256_hash(&bytes)) != file_hash_owned {
                                return Err(NixError::HashMismatch);
                            }
                            let mut tmp = match &staging_dir {
                                Some(dir) => {
                                    let incoming = dir.join("incoming");
                                    let _ = std::fs::create_dir_all(&incoming);
                                    tempfile::NamedTempFile::new_in(&incoming)
                                        .map_err(|_| NixError::BadCompression)?
                                }
                                None => tempfile::NamedTempFile::new()
                                    .map_err(|_| NixError::BadCompression)?,
                            };
                            tmp.as_file_mut()
                                .write_all(&bytes)
                                .map_err(|_| NixError::BadCompression)?;
                            tmp.as_file_mut()
                                .flush()
                                .map_err(|_| NixError::BadCompression)?;
                            tmp
                        }
                    };

                    let nar_file = if compression == nix::Compression::None {
                        wire_file
                    } else {
                        let mut decomp_tmp = match &staging_dir {
                            Some(dir) => {
                                let incoming = dir.join("incoming");
                                let _ = std::fs::create_dir_all(&incoming);
                                tempfile::NamedTempFile::new_in(&incoming)
                                    .map_err(|_| NixError::BadCompression)?
                            }
                            None => tempfile::NamedTempFile::new()
                                .map_err(|_| NixError::BadCompression)?,
                        };
                        let src = std::fs::File::open(wire_file.path())
                            .map_err(|_| NixError::BadCompression)?;
                        let mut buf_out = io::BufWriter::new(decomp_tmp.as_file_mut());
                        decompress_nar_stream(
                            compression,
                            io::BufReader::new(src),
                            &mut buf_out,
                            upload_limit,
                        )
                        .map_err(|_| NixError::BadCompression)?;
                        buf_out.flush().map_err(|_| NixError::BadCompression)?;
                        drop(buf_out);
                        decomp_tmp
                    };

                    let validated = validate_nar_file_sync(nar_file.path())?;
                    Ok((validated, nar_file))
                },
            )
            .await;

            let (validated, nar_temp_file) = match verified_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    return status_response(nix_error_status(&err), content_type, Vec::new());
                }
                Err(_) => return persistence_failure_response(SurfaceId::Nix, &policy.domain),
            };
            let nar_hash = validated.nar_hash.clone();
            let temp_staged_payload = StagedPayload::File {
                path: nar_temp_file.path().to_path_buf(),
                len: usize::try_from(validated.nar_size).unwrap_or(usize::MAX),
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
                let mut payload = staging.new_payload("nix/nars", &nar_hash);
                let fallback = staging.spill_path("nix/nars", &nar_hash);
                if payload
                    .overwrite_from_file(nar_temp_file.path(), fallback)
                    .is_err()
                {
                    return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                }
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
                        NarSource::Staged(&temp_staged_payload, &validated),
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
                    let mut payload = staging.new_payload("nix/nars", &nar_hash);
                    let fallback = staging.spill_path("nix/nars", &nar_hash);
                    if payload
                        .overwrite_from_file(nar_temp_file.path(), fallback)
                        .is_ok()
                    {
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
                            .write_content_stream(io::Cursor::new(&payload_bytes))
                            .await
                        else {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        };
                        let meta_digest = nix::nix_binding_metadata_digest(
                            &held.payload.store_path,
                            &new_text,
                            &held.payload.refs,
                        );
                        let ref_hashes: Vec<Vec<u8>> = held
                            .payload
                            .refs
                            .iter()
                            .map(|(rp, _)| rp.hash.clone())
                            .collect();
                        let Ok(wal_meta) = nix::encode_nix_wal_meta_with_details(
                            &NixBindingWalMeta {
                                payload_content_ref: payload_ref,
                                nar_content_ref: held.payload.nar_content_ref,
                                metadata_digest: meta_digest,
                            },
                            held.nar_size,
                            &ref_hashes,
                        ) else {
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
            let staged_nar_payload = {
                let mut staging = service.inner.staging.lock().await;
                staging.prune_expired(now, |_| nix_age);
                staging
                    .nix_nars
                    .iter()
                    .find(|item| item.nar_hash == facts.nar_hash)
                    .map(|item| item.payload.clone())
            };

            let resolved_source = if let Some(payload) = staged_nar_payload {
                match validate_staged_nar_streaming(&payload).await {
                    Ok(validated) => Some((Some((payload, validated)), None)),
                    Err(err) => {
                        return status_response(nix_error_status(&err), content_type, Vec::new());
                    }
                }
            } else {
                find_live_nar_binding(
                    service,
                    &policy.domain,
                    policy,
                    &nix_config.store_dir,
                    &facts.nar_hash,
                    now,
                )
                .await
                .map(|live_nar| (None, Some(live_nar)))
            };

            match resolved_source {
                Some((staged_opt, live_opt)) => {
                    let Ok((bundle, writer)) = service
                        .resolve_surface_writer(SurfaceId::Nix, &policy.domain, now)
                        .await
                    else {
                        return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                    };
                    let mut pack_writer =
                        service.open_surface_pack_writer(&policy.domain, writer.clone());
                    let pending_live = BTreeMap::new();
                    let nar_source = match (&staged_opt, &live_opt) {
                        (Some((p, v)), _) => NarSource::Staged(p, v),
                        (_, Some(live)) => NarSource::ExistingLive {
                            nar_ref: live.payload.nar_content_ref,
                            nar_hash: &live.nar_hash,
                            nar_size: live.nar_size,
                            content_id: live.content_id,
                        },
                        (None, None) => {
                            return persistence_failure_response(SurfaceId::Nix, &policy.domain);
                        }
                    };
                    match prepare_nix_commit(
                        service,
                        &policy.domain,
                        policy,
                        &nix_config,
                        body,
                        nar_source,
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
        let candidates: Vec<(StagedInfo, Vec<u8>, StagedPayload)> = {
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
                {
                    list.push((info.clone(), facts.nar_hash, staged_nar.payload.clone()));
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

        for (info, _nhash, payload) in candidates {
            let Ok(validated) = validate_staged_nar_streaming(&payload).await else {
                committed_infos.push(info.0);
                continue;
            };
            match prepare_nix_commit(
                service,
                domain,
                policy,
                nix_config,
                &info.0,
                NarSource::Staged(&payload, &validated),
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
