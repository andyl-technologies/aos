//! Zero-hydration OCI Distribution Spec v1.1 HTTP surface adapter for `terraned`.
//!
//! Handles `/v2/`, paginated tag listings (`Link` header), referrers with
//! `?artifactType=` filtering, monolithic and chunked streaming blob uploads
//! with `Content-Range` validation, repo-scoped blobs and authorized
//! cross-repository mounts, ranged (`206 Partial Content`) blob fetches,
//! `WWW-Authenticate` challenges, and manifest operations directly against the
//! unified `ns = "oci"` catalog with zero in-RAM blob maps and zero full-state
//! cloning.

use std::io::Read as _;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use serde_json::json;
use sha2::{Digest as Sha2Digest, Sha256};
use terrane_authz::Verb;
use terrane_catalog::{EntryKind, GENESIS_HASH, WalEntry};
use terrane_core::base::Digest;
use terrane_core::ident::{FILE_DOMAIN, hex_encode};
use terrane_format::domain::Domain;
use terrane_surfaces::oci::{
    BlobMeta, DEFAULT_MEDIA_TYPE, DIGEST_PREFIX, ManifestMeta, OCI_NAMESPACE, OciError, OciKey,
    OciNames, ReferrerMeta, blob_key, decode_blob_meta, decode_manifest_meta,
    decode_referrer_meta_with_artifact_type, decode_repo_blob_key, decode_tag_meta,
    encode_blob_meta, encode_manifest_meta, encode_referrer_meta_with_artifact_type,
    encode_tag_meta, manifest_key, mk_oci_wal_entry, oci_manifest_content_id,
    oci_referrer_content_id, oci_repo_blob_content_id, oci_tag_content_id, parse_manifest_metadata,
    referrer_key, referrer_prefix, repo_blob_key, tag_key, tag_prefix,
};

use crate::service::{SurfaceKeyLookup, TerranedService};

use super::auth::{
    AuthCheckError, ParsedHttpRange, SurfaceAuthContext, caller_can_read_oci_source_repo,
    check_auth, derive_public_base_url, parse_http_range_header, parse_query_params,
    percent_decode_bytes, set_header, status_response, streaming_response,
};
use super::staging::{OciUploadSession, StagedPayload};
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, StreamedUploadFile, SurfaceExposurePolicy, SurfaceId,
    SurfaceWriter, persistence_failure_response, record_auth_error_metric,
};

/// Validates an optional OCI `PATCH` / `PUT` `Content-Range: <start>-<end>`
/// header against the session's `current_offset` and incoming `chunk_len`.
///
/// Returns `true` if no `Content-Range` header is present or if the range
/// strictly matches `start == current_offset` and `end - start + 1 == chunk_len`.
fn validate_upload_content_range(headers: &HeaderMap, current_offset: u64, chunk_len: u64) -> bool {
    let Some(raw_hdr) = headers.get(header::CONTENT_RANGE) else {
        return true;
    };
    let Ok(raw) = raw_hdr.to_str() else {
        return false;
    };
    let spec = raw.trim();
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return false;
    };
    if start_s.is_empty()
        || end_s.is_empty()
        || !start_s.bytes().all(|b| b.is_ascii_digit())
        || !end_s.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let (Ok(start), Ok(end)) = (start_s.parse::<u64>(), end_s.parse::<u64>()) else {
        return false;
    };
    if start > end || start != current_offset {
        return false;
    }
    end.checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .is_some_and(|expected_len| expected_len == chunk_len)
}

async fn next_oci_attested_at(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    key: &[u8],
    now: u64,
) -> u64 {
    match service
        .lookup_surface_record_with_tombstone(domain, policy, OCI_NAMESPACE, key, now)
        .await
    {
        SurfaceKeyLookup::Live(rec, _) => now.max(rec.val.attested_at.saturating_add(1)),
        SurfaceKeyLookup::Tombstone { attested_at } => now.max(attested_at.saturating_add(1)),
        SurfaceKeyLookup::Absent => now,
    }
}

async fn lookup_live_blob_meta(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    hash_hex: &[u8],
    now: u64,
) -> Option<BlobMeta> {
    let (rec, _) = service
        .lookup_surface_record(domain, policy, OCI_NAMESPACE, &blob_key(hash_hex), now)
        .await?;
    decode_blob_meta(&rec.val.metadata)
}

/// Looks up a blob that is BOTH live in `b/<hash>` AND linked into `repo` via
/// `l/<repo>:<hash>`, enforcing repository-scoped blob isolation.
async fn lookup_live_repo_blob_meta(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    repo: &[u8],
    hash_hex: &[u8],
    now: u64,
) -> Option<BlobMeta> {
    service
        .lookup_surface_record(
            domain,
            policy,
            OCI_NAMESPACE,
            &repo_blob_key(repo, hash_hex),
            now,
        )
        .await?;
    lookup_live_blob_meta(service, domain, policy, hash_hex, now).await
}

async fn lookup_live_manifest_meta(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    repo: &[u8],
    digest: &[u8],
    now: u64,
) -> Option<ManifestMeta> {
    let (rec, _) = service
        .lookup_surface_record(
            domain,
            policy,
            OCI_NAMESPACE,
            &manifest_key(repo, digest),
            now,
        )
        .await?;
    decode_manifest_meta(&rec.val.metadata)
}

async fn lookup_live_tag(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    repo: &[u8],
    tag: &[u8],
    now: u64,
) -> Option<Vec<u8>> {
    let (rec, _) = service
        .lookup_surface_record(domain, policy, OCI_NAMESPACE, &tag_key(repo, tag), now)
        .await?;
    decode_tag_meta(&rec.val.metadata)
}

fn manifest_prefix_for_repo(repo: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + repo.len() + 1);
    out.extend_from_slice(b"m/");
    out.extend_from_slice(repo);
    out.push(b':');
    out
}

async fn is_blob_referenced_in_repo(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    repo: &[u8],
    hash_hex: &[u8],
    now: u64,
) -> bool {
    let manifests = service
        .scan_surface_records(
            domain,
            policy,
            OCI_NAMESPACE,
            &manifest_prefix_for_repo(repo),
            now,
        )
        .await;
    manifests.into_iter().any(|(rec, _)| {
        decode_manifest_meta(&rec.val.metadata)
            .is_some_and(|m| m.blob_refs.iter().any(|h| h.as_slice() == hash_hex))
    })
}

async fn is_blob_referenced_outside_repo(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    excluded_repo: &[u8],
    hash_hex: &[u8],
    now: u64,
) -> bool {
    let links = service
        .scan_surface_records(domain, policy, OCI_NAMESPACE, b"l/", now)
        .await;
    if links.into_iter().any(|(rec, _)| {
        decode_repo_blob_key(&rec.rkey.key)
            .is_some_and(|(r, h)| h.as_slice() == hash_hex && r.as_slice() != excluded_repo)
    }) {
        return true;
    }
    let manifests = service
        .scan_surface_records(domain, policy, OCI_NAMESPACE, b"m/", now)
        .await;
    manifests.into_iter().any(|(rec, _)| {
        decode_manifest_meta(&rec.val.metadata)
            .is_some_and(|m| m.blob_refs.iter().any(|h| h.as_slice() == hash_hex))
    })
}

async fn is_manifest_referenced_by_index(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    repo: &[u8],
    digest: &[u8],
    now: u64,
) -> bool {
    let manifests = service
        .scan_surface_records(
            domain,
            policy,
            OCI_NAMESPACE,
            &manifest_prefix_for_repo(repo),
            now,
        )
        .await;
    manifests.into_iter().any(|(rec, _)| {
        decode_manifest_meta(&rec.val.metadata)
            .is_some_and(|m| m.manifest_refs.iter().any(|c| c.as_slice() == digest))
    })
}

async fn is_manifest_referenced_by_tag(
    service: &TerranedService,
    domain: &Domain,
    policy: &SurfaceExposurePolicy,
    repo: &[u8],
    digest: &[u8],
    now: u64,
) -> bool {
    let tags = service
        .scan_surface_records(domain, policy, OCI_NAMESPACE, &tag_prefix(repo), now)
        .await;
    tags.into_iter()
        .any(|(rec, _)| decode_tag_meta(&rec.val.metadata).is_some_and(|d| d.as_slice() == digest))
}

/// Computes both `sha256:<64-hex>` and `oci_blob_content_id` (`file_id`) in a
/// single bounded-RAM streaming pass over a staged payload.
fn hash_oci_payload_streaming(payload: &StagedPayload) -> std::io::Result<(Vec<u8>, Digest)> {
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    b3.update(FILE_DOMAIN.as_bytes());
    b3.update(&[0x00]);
    match payload {
        StagedPayload::Memory(bytes) => {
            sha.update(bytes);
            b3.update(bytes);
        }
        StagedPayload::File { path, .. } => {
            let mut file = std::fs::File::open(path)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                sha.update(&buf[..n]);
                b3.update(&buf[..n]);
            }
        }
    }
    let sha_hex = hex_encode(&sha.finalize());
    let mut digest_bytes = Vec::with_capacity(DIGEST_PREFIX.len() + sha_hex.len());
    digest_bytes.extend_from_slice(DIGEST_PREFIX);
    digest_bytes.extend_from_slice(sha_hex.as_bytes());
    Ok((digest_bytes, Digest::new(*b3.finalize().as_bytes())))
}

async fn commit_oci_blob_payload(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    repo: &str,
    digest_str: &str,
    payload: StagedPayload,
    now: u64,
) -> Response<Body> {
    let domain = &policy.domain;
    let Some(hash_hex) = OciNames::parse_digest(digest_str.as_bytes()) else {
        return oci_error_from_domain(OciError::DigestInvalid);
    };
    let hash_payload = payload.clone();
    let Ok(Ok((computed_digest, content_id))) =
        tokio::task::spawn_blocking(move || hash_oci_payload_streaming(&hash_payload)).await
    else {
        return persistence_failure_response(SurfaceId::Oci, domain);
    };
    if computed_digest.as_slice() != digest_str.as_bytes() {
        return oci_error_from_domain(OciError::DigestInvalid);
    }

    let Ok((bundle, writer)) = service
        .resolve_surface_writer(SurfaceId::Oci, domain, now)
        .await
    else {
        return persistence_failure_response(SurfaceId::Oci, domain);
    };
    let Ok(reader) = payload.open_async_reader().await else {
        return persistence_failure_response(SurfaceId::Oci, domain);
    };
    let mut pack_writer = service.open_surface_pack_writer(domain, writer.clone());
    let Ok((cref, total_size)) = pack_writer.write_content_stream(reader).await else {
        return persistence_failure_response(SurfaceId::Oci, domain);
    };
    let Some(meta) = encode_blob_meta(&BlobMeta {
        size: total_size,
        content_ref: cref,
    }) else {
        return persistence_failure_response(SurfaceId::Oci, domain);
    };

    let bkey = blob_key(&hash_hex);
    let rkey = repo_blob_key(repo.as_bytes(), &hash_hex);
    let blob_at = next_oci_attested_at(service, domain, policy, &bkey, now).await;
    let repo_at = next_oci_attested_at(service, domain, policy, &rkey, now).await;
    let entries = vec![
        mk_oci_wal_entry(&bkey, content_id, meta, blob_at),
        mk_oci_wal_entry(
            &rkey,
            oci_repo_blob_content_id(repo.as_bytes(), &hash_hex),
            Vec::new(),
            repo_at,
        ),
    ];

    let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
        return persistence_failure_response(SurfaceId::Oci, domain);
    };
    if service
        .publish_surface_delta(domain, &bundle, &writer, entries, uploaded_packs, now)
        .await
        .is_err()
    {
        return persistence_failure_response(SurfaceId::Oci, domain);
    }

    let mut r = status_response(StatusCode::CREATED, "application/json", Vec::new());
    add_oci_api_version(&mut r);
    set_header(
        &mut r,
        header::LOCATION,
        &format!("/v2/{repo}/blobs/{digest_str}"),
    );
    set_header(
        &mut r,
        HeaderName::from_static("docker-content-digest"),
        digest_str,
    );
    r
}

/// Handles one HTTP request routed to the OCI Distribution Spec v1.1 surface.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_oci(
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
    let required_verb = match *method {
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE => Verb::Commit,
        _ => Verb::Read,
    };

    let (active_recalls, oci_age) = {
        let state = service.inner.state.read().await;
        (
            state.active_recalls_for(&policy.domain, &service.inner.config),
            state.surfaces.effective_staging_age(SurfaceId::Oci),
        )
    };
    let upload_limit = service.effective_surface_upload_limit();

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
    let mut writer_out = None;
    if let Err(err) = check_auth(
        SurfaceId::Oci,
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
            return oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "not found");
        }
        return match err {
            AuthCheckError::Unauthenticated | AuthCheckError::ReplayRejected => {
                let mut resp = oci_error_response(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "authentication required",
                );
                let realm = match derive_public_base_url(
                    service.inner.config.public_url.as_deref(),
                    service.inner.config.tls_enabled,
                    headers,
                ) {
                    Some(base) => format!("{base}/v2/token"),
                    None => "/v2/token".to_owned(),
                };
                set_header(
                    &mut resp,
                    header::WWW_AUTHENTICATE,
                    &format!("Bearer realm=\"{realm}\",service=\"terrane\""),
                );
                resp
            }
            AuthCheckError::Forbidden => oci_error_response(
                StatusCode::FORBIDDEN,
                "DENIED",
                "requested access is denied",
            ),
        };
    }

    if !matches!(
        *method,
        Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "method not allowed",
        );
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
        return handle_oci_tags_list(service, policy, method, repo, raw_query, now).await;
    }

    // Referrers API: GET /v2/<repo>/referrers/<digest>[?artifactType=]
    if let Some((repo, digest)) = rest.rsplit_once("/referrers/") {
        return handle_oci_referrers(service, policy, method, repo, digest, raw_query, now).await;
    }

    // Blob upload initiation: POST /v2/<repo>/blobs/uploads/ (or /blobs/uploads)
    if let Some(repo) = rest
        .strip_suffix("/blobs/uploads/")
        .or_else(|| rest.strip_suffix("/blobs/uploads"))
    {
        return handle_oci_blob_upload_start(
            service,
            policy,
            method,
            repo,
            raw_query,
            headers,
            body,
            streamed_body,
            now,
            nonce,
            upload_limit,
            oci_age,
        )
        .await;
    }

    // Active upload session operations: PATCH / PUT / GET / DELETE /v2/<repo>/blobs/uploads/<uuid>
    if let Some((repo, uuid)) = rest.rsplit_once("/blobs/uploads/") {
        return handle_oci_blob_upload_session(
            service,
            policy,
            method,
            repo,
            uuid,
            raw_query,
            headers,
            body,
            streamed_body,
            now,
            upload_limit,
            oci_age,
        )
        .await;
    }

    // Blob access: GET | HEAD | DELETE /v2/<repo>/blobs/<digest>
    if let Some((repo, digest)) = rest.rsplit_once("/blobs/") {
        return handle_oci_blob(service, policy, method, repo, digest, headers, now).await;
    }

    // Manifest operations: GET | HEAD | PUT | DELETE /v2/<repo>/manifests/<ref>
    if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
        return handle_oci_manifest(service, policy, method, repo, reference, headers, body, now)
            .await;
    }

    oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown OCI route")
}

async fn handle_oci_tags_list(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    repo: &str,
    raw_query: &str,
    now: u64,
) -> Response<Body> {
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
    let scanned = service
        .scan_surface_records(
            &policy.domain,
            policy,
            OCI_NAMESPACE,
            &tag_prefix(repo.as_bytes()),
            now,
        )
        .await;
    let mut tags: Vec<String> = Vec::new();
    for (rec, _) in scanned {
        if let (Some(OciKey::Tag { repo: r, name }), Some(digest)) = (
            OciKey::decode(&rec.rkey.key),
            decode_tag_meta(&rec.val.metadata),
        ) && r == repo.as_bytes()
            && lookup_live_manifest_meta(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &digest,
                now,
            )
            .await
            .is_some()
        {
            tags.push(String::from_utf8_lossy(&name).into_owned());
        }
    }
    tags.sort();
    let params = parse_query_params(raw_query);
    if let Some(last) = params.get("last") {
        tags.retain(|t| t.as_str() > last.as_str());
    }
    let mut next_link: Option<String> = None;
    if let Some(n_raw) = params.get("n")
        && let Ok(n) = n_raw.parse::<usize>()
    {
        let has_more = tags.len() > n;
        tags.truncate(n);
        if has_more && let Some(last_tag) = tags.last() {
            next_link = Some(format!(
                "</v2/{repo}/tags/list?n={n}&last={last_tag}>; rel=\"next\""
            ));
        }
    }
    let payload = json!({ "name": repo, "tags": tags });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut resp = status_response(StatusCode::OK, "application/json", bytes);
    add_oci_api_version(&mut resp);
    if let Some(link) = next_link {
        set_header(&mut resp, header::LINK, &link);
    }
    resp
}

async fn handle_oci_referrers(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    repo: &str,
    subject: &str,
    raw_query: &str,
    now: u64,
) -> Response<Body> {
    if *method != Method::GET {
        return oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "only GET allowed on referrers",
        );
    }
    if !OciNames::valid_repo(repo.as_bytes()) {
        return oci_error_from_domain(OciError::NameInvalid);
    }
    if OciNames::parse_digest(subject.as_bytes()).is_none() {
        return oci_error_from_domain(OciError::DigestInvalid);
    }
    let params = parse_query_params(raw_query);
    let filter_artifact_type = params
        .get("artifactType")
        .map(|raw| percent_decode_bytes(raw));

    let scanned = service
        .scan_surface_records(
            &policy.domain,
            policy,
            OCI_NAMESPACE,
            &referrer_prefix(repo.as_bytes(), subject.as_bytes()),
            now,
        )
        .await;
    let mut descriptors: Vec<serde_json::Value> = Vec::new();
    for (rec, _) in scanned {
        if let (
            Some(OciKey::Referrer {
                repo: r,
                subject: s,
                referrer: ref_digest,
            }),
            Some((rm, artifact_type)),
        ) = (
            OciKey::decode(&rec.rkey.key),
            decode_referrer_meta_with_artifact_type(&rec.val.metadata),
        ) && r == repo.as_bytes()
            && s == subject.as_bytes()
            && lookup_live_manifest_meta(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &ref_digest,
                now,
            )
            .await
            .is_some()
        {
            if let Some(ref wanted) = filter_artifact_type
                && artifact_type.as_deref() != Some(wanted.as_slice())
            {
                continue;
            }
            let mut desc = json!({
                "mediaType": String::from_utf8_lossy(&rm.media_type),
                "digest": String::from_utf8_lossy(&ref_digest),
                "size": rm.size,
            });
            if let Some(at) = artifact_type
                && let Some(obj) = desc.as_object_mut()
            {
                obj.insert(
                    "artifactType".to_owned(),
                    json!(String::from_utf8_lossy(&at)),
                );
            }
            descriptors.push(desc);
        }
    }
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
    if filter_artifact_type.is_some() {
        set_header(
            &mut http_resp,
            HeaderName::from_static("oci-filters-applied"),
            "artifactType",
        );
    }
    http_resp
}

#[allow(clippy::too_many_arguments)]
async fn handle_oci_blob_upload_start(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    repo: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    now: u64,
    nonce: [u8; 16],
    upload_limit: u64,
    oci_age: u64,
) -> Response<Body> {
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
        if !OciNames::valid_repo(from_repo.as_bytes()) {
            return oci_error_from_domain(OciError::NameInvalid);
        }
        let Some(hash_hex) = OciNames::parse_digest(mount_digest.as_bytes()) else {
            return oci_error_from_domain(OciError::DigestInvalid);
        };
        let can_read_source = caller_can_read_oci_source_repo(
            policy,
            headers,
            &service.inner.config.surface_bearer_tokens,
            now,
            from_repo,
        );
        if can_read_source
            && lookup_live_repo_blob_meta(
                service,
                &policy.domain,
                policy,
                from_repo.as_bytes(),
                &hash_hex,
                now,
            )
            .await
            .is_some()
        {
            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Oci, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };
            let dest_link_key = repo_blob_key(repo.as_bytes(), &hash_hex);
            let link_at =
                next_oci_attested_at(service, &policy.domain, policy, &dest_link_key, now).await;
            let entry = mk_oci_wal_entry(
                &dest_link_key,
                oci_repo_blob_content_id(repo.as_bytes(), &hash_hex),
                Vec::new(),
                link_at,
            );
            if service
                .publish_surface_delta(
                    &policy.domain,
                    &bundle,
                    &writer,
                    vec![entry],
                    Vec::new(),
                    now,
                )
                .await
                .is_err()
            {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            }
            let mut r = status_response(StatusCode::CREATED, "application/json", Vec::new());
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
            return r;
        }
        return start_oci_upload_session(service, repo, now, nonce, oci_age).await;
    }

    // Monolithic upload: POST /v2/<repo>/blobs/uploads/?digest=<digest>
    if let Some(digest) = params.get("digest") {
        let len = streamed_body
            .as_ref()
            .map_or(body.len() as u64, |sf| sf.len);
        if len > upload_limit {
            return oci_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SIZE_INVALID",
                "upload exceeds maximum allowed size",
            );
        }
        let payload = match streamed_body {
            Some(ref sf) => StagedPayload::File {
                path: sf.file.path().to_path_buf(),
                len: usize::try_from(sf.len).unwrap_or(usize::MAX),
            },
            None => StagedPayload::Memory(body.to_vec()),
        };
        return commit_oci_blob_payload(service, policy, repo, digest, payload, now).await;
    }

    start_oci_upload_session(service, repo, now, nonce, oci_age).await
}

async fn start_oci_upload_session(
    service: &TerranedService,
    repo: &str,
    now: u64,
    nonce: [u8; 16],
    oci_age: u64,
) -> Response<Body> {
    let mut staging = service.inner.staging.lock().await;
    staging.prune_expired(now, |_| oci_age);
    if staging.oci_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE {
        return oci_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "TOOMANYREQUESTS",
            "too many active upload sessions",
        );
    }
    let uuid = format!("upload-{}", hex_encode(&nonce));
    let payload = staging.new_payload("oci", uuid.as_bytes());
    let session = OciUploadSession {
        repo: repo.to_owned(),
        payload,
        created_at: now,
    };
    staging.persist_oci_meta(&uuid, &session);
    staging.oci_uploads.insert(uuid.clone(), session);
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

fn range_not_satisfiable_upload_response(
    repo: &str,
    uuid: &str,
    current_offset: usize,
) -> Response<Body> {
    let range = format_upload_range(current_offset);
    let mut r = oci_error_response(
        StatusCode::RANGE_NOT_SATISFIABLE,
        "RANGE_INVALID",
        "upload Content-Range does not match current offset or body length",
    );
    set_header(
        &mut r,
        header::LOCATION,
        &format!("/v2/{repo}/blobs/uploads/{uuid}"),
    );
    set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), uuid);
    set_header(&mut r, header::RANGE, &range);
    r
}

#[allow(clippy::too_many_arguments)]
async fn handle_oci_blob_upload_session(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    repo: &str,
    uuid: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    now: u64,
    upload_limit: u64,
    oci_age: u64,
) -> Response<Body> {
    if !OciNames::valid_repo(repo.as_bytes()) {
        return oci_error_from_domain(OciError::NameInvalid);
    }
    match *method {
        Method::GET => {
            let mut staging = service.inner.staging.lock().await;
            staging.prune_expired(now, |_| oci_age);
            staging.ensure_oci_session_loaded(uuid);
            let Some(session) = staging.oci_uploads.get(uuid) else {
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
            let range = format_upload_range(session.payload.len());
            let mut r = status_response(StatusCode::NO_CONTENT, "application/json", Vec::new());
            add_oci_api_version(&mut r);
            set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), uuid);
            set_header(&mut r, header::RANGE, &range);
            r
        }
        Method::PATCH => {
            let chunk_len = streamed_body
                .as_ref()
                .map_or(body.len() as u64, |sf| sf.len);
            let mut staging = service.inner.staging.lock().await;
            staging.prune_expired(now, |_| oci_age);
            staging.ensure_oci_session_loaded(uuid);
            let spill = staging.spill_path("oci", uuid.as_bytes());
            let Some(session) = staging.oci_uploads.get_mut(uuid) else {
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
            let current_offset = session.payload.len();
            if !validate_upload_content_range(headers, current_offset as u64, chunk_len) {
                return range_not_satisfiable_upload_response(repo, uuid, current_offset);
            }
            if (current_offset as u64).saturating_add(chunk_len) > upload_limit {
                return oci_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "SIZE_INVALID",
                    "upload exceeds maximum allowed size",
                );
            }
            let append_res = match streamed_body {
                Some(ref sf) => session
                    .payload
                    .append_from_file(sf.file.path(), spill)
                    .map(|_| ()),
                None => session.payload.append(body),
            };
            if append_res.is_err() {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            }
            let range = format_upload_range(session.payload.len());
            let mut r = status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
            add_oci_api_version(&mut r);
            set_header(
                &mut r,
                header::LOCATION,
                &format!("/v2/{repo}/blobs/uploads/{uuid}"),
            );
            set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), uuid);
            set_header(&mut r, header::RANGE, &range);
            r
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
            let chunk_len = streamed_body
                .as_ref()
                .map_or(body.len() as u64, |sf| sf.len);
            let payload_to_commit = {
                let mut staging = service.inner.staging.lock().await;
                staging.prune_expired(now, |_| oci_age);
                staging.ensure_oci_session_loaded(uuid);
                let spill = staging.spill_path("oci", uuid.as_bytes());
                let Some(session) = staging.oci_uploads.get_mut(uuid) else {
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
                let current_offset = session.payload.len();
                if !validate_upload_content_range(headers, current_offset as u64, chunk_len) {
                    return range_not_satisfiable_upload_response(repo, uuid, current_offset);
                }
                if (current_offset as u64).saturating_add(chunk_len) > upload_limit {
                    return oci_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "SIZE_INVALID",
                        "upload exceeds maximum allowed size",
                    );
                }
                if chunk_len > 0 {
                    let append_res = match streamed_body {
                        Some(ref sf) => session
                            .payload
                            .append_from_file(sf.file.path(), spill)
                            .map(|_| ()),
                        None => session.payload.append(body),
                    };
                    if append_res.is_err() {
                        return persistence_failure_response(SurfaceId::Oci, &policy.domain);
                    }
                }
                session.payload.clone()
            };

            let resp =
                commit_oci_blob_payload(service, policy, repo, digest, payload_to_commit, now)
                    .await;
            if resp.status() == StatusCode::CREATED {
                let mut staging = service.inner.staging.lock().await;
                if let Some(removed) = staging.oci_uploads.remove(uuid) {
                    removed.payload.cleanup_disk();
                }
                staging.remove_oci_meta_disk(uuid);
            }
            resp
        }
        Method::DELETE => {
            let mut staging = service.inner.staging.lock().await;
            staging.prune_expired(now, |_| oci_age);
            staging.ensure_oci_session_loaded(uuid);
            if staging
                .oci_uploads
                .get(uuid)
                .is_some_and(|session| session.repo == repo)
            {
                if let Some(removed) = staging.oci_uploads.remove(uuid) {
                    removed.payload.cleanup_disk();
                }
                staging.remove_oci_meta_disk(uuid);
                let mut r = status_response(StatusCode::NO_CONTENT, "application/json", Vec::new());
                add_oci_api_version(&mut r);
                return r;
            }
            oci_error_response(
                StatusCode::NOT_FOUND,
                "BLOB_UPLOAD_UNKNOWN",
                "upload session not found",
            )
        }
        _ => oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "unsupported upload method",
        ),
    }
}

async fn handle_oci_blob(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    repo: &str,
    digest: &str,
    headers: &HeaderMap,
    now: u64,
) -> Response<Body> {
    if !OciNames::valid_repo(repo.as_bytes()) {
        return oci_error_from_domain(OciError::NameInvalid);
    }
    let Some(hash_hex) = OciNames::parse_digest(digest.as_bytes()) else {
        return oci_error_from_domain(OciError::DigestInvalid);
    };

    match *method {
        Method::HEAD => {
            let Some(meta) = lookup_live_repo_blob_meta(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &hash_hex,
                now,
            )
            .await
            else {
                return oci_error_from_domain(OciError::BlobUnknown);
            };
            let mut r = status_response(StatusCode::OK, "application/octet-stream", Vec::new());
            add_oci_api_version(&mut r);
            set_header(&mut r, header::CONTENT_LENGTH, &meta.size.to_string());
            set_header(&mut r, header::ACCEPT_RANGES, "bytes");
            set_header(
                &mut r,
                HeaderName::from_static("docker-content-digest"),
                digest,
            );
            r
        }
        Method::GET => {
            let Some(meta) = lookup_live_repo_blob_meta(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &hash_hex,
                now,
            )
            .await
            else {
                return oci_error_from_domain(OciError::BlobUnknown);
            };
            match parse_http_range_header(headers, meta.size) {
                ParsedHttpRange::Unsatisfiable => {
                    let mut r = oci_error_response(
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        "RANGE_INVALID",
                        "requested byte range is not satisfiable",
                    );
                    set_header(&mut r, header::ACCEPT_RANGES, "bytes");
                    set_header(
                        &mut r,
                        header::CONTENT_RANGE,
                        &format!("bytes */{}", meta.size),
                    );
                    r
                }
                ParsedHttpRange::Single {
                    start,
                    end_inclusive,
                } => {
                    let Ok(Some((total_len, stream))) = service
                        .read_content_range_stream_on_demand(
                            &policy.domain,
                            &meta.content_ref,
                            start,
                            end_inclusive,
                        )
                        .await
                    else {
                        return oci_error_from_domain(OciError::BlobUnknown);
                    };
                    let slice_len = end_inclusive.saturating_sub(start).saturating_add(1);
                    let mut r = streaming_response(
                        StatusCode::PARTIAL_CONTENT,
                        "application/octet-stream",
                        slice_len,
                        Body::from_stream(stream),
                    );
                    add_oci_api_version(&mut r);
                    set_header(&mut r, header::ACCEPT_RANGES, "bytes");
                    set_header(
                        &mut r,
                        header::CONTENT_RANGE,
                        &format!("bytes {start}-{end_inclusive}/{total_len}"),
                    );
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        digest,
                    );
                    r
                }
                ParsedHttpRange::None => {
                    let Ok(Some((total_len, stream))) = service
                        .read_content_stream_on_demand(&policy.domain, &meta.content_ref)
                        .await
                    else {
                        return oci_error_from_domain(OciError::BlobUnknown);
                    };
                    let mut r = streaming_response(
                        StatusCode::OK,
                        "application/octet-stream",
                        total_len,
                        Body::from_stream(stream),
                    );
                    add_oci_api_version(&mut r);
                    set_header(&mut r, header::ACCEPT_RANGES, "bytes");
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        digest,
                    );
                    r
                }
            }
        }
        Method::DELETE => {
            if lookup_live_repo_blob_meta(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &hash_hex,
                now,
            )
            .await
            .is_none()
            {
                return oci_error_from_domain(OciError::BlobUnknown);
            }
            if is_blob_referenced_in_repo(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &hash_hex,
                now,
            )
            .await
            {
                return oci_error_from_domain(OciError::Denied);
            }
            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Oci, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };
            let rkey = repo_blob_key(repo.as_bytes(), &hash_hex);
            let rkey_at = next_oci_attested_at(service, &policy.domain, policy, &rkey, now).await;
            let mut entries = vec![WalEntry {
                ns: OCI_NAMESPACE.to_vec(),
                key: rkey,
                content_id: GENESIS_HASH,
                metadata: Vec::new(),
                attested_at: rkey_at,
                kind: EntryKind::Tombstone,
            }];
            if !is_blob_referenced_outside_repo(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &hash_hex,
                now,
            )
            .await
            {
                let bkey = blob_key(&hash_hex);
                let bkey_at =
                    next_oci_attested_at(service, &policy.domain, policy, &bkey, now).await;
                entries.push(WalEntry {
                    ns: OCI_NAMESPACE.to_vec(),
                    key: bkey,
                    content_id: GENESIS_HASH,
                    metadata: Vec::new(),
                    attested_at: bkey_at,
                    kind: EntryKind::Tombstone,
                });
            }
            if service
                .publish_surface_delta(&policy.domain, &bundle, &writer, entries, Vec::new(), now)
                .await
                .is_err()
            {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            }
            let mut r = status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
            add_oci_api_version(&mut r);
            r
        }
        _ => oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "method not allowed on blob",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_oci_manifest(
    service: &TerranedService,
    policy: &SurfaceExposurePolicy,
    method: &Method,
    repo: &str,
    reference: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
) -> Response<Body> {
    if !OciNames::valid_repo(repo.as_bytes()) {
        return oci_error_from_domain(OciError::NameInvalid);
    }
    let is_digest = OciNames::parse_digest(reference.as_bytes()).is_some();

    match *method {
        Method::HEAD | Method::GET => {
            let resolved_digest = if is_digest {
                reference.as_bytes().to_vec()
            } else {
                if !OciNames::valid_tag(reference.as_bytes()) {
                    return oci_error_from_domain(OciError::TagInvalid);
                }
                let Some(d) = lookup_live_tag(
                    service,
                    &policy.domain,
                    policy,
                    repo.as_bytes(),
                    reference.as_bytes(),
                    now,
                )
                .await
                else {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                };
                d
            };
            let Some(mmeta) = lookup_live_manifest_meta(
                service,
                &policy.domain,
                policy,
                repo.as_bytes(),
                &resolved_digest,
                now,
            )
            .await
            else {
                return oci_error_from_domain(OciError::ManifestUnknown);
            };
            let ct = String::from_utf8(mmeta.media_type.clone())
                .unwrap_or_else(|_| String::from_utf8_lossy(DEFAULT_MEDIA_TYPE).into_owned());
            let digest_str = String::from_utf8_lossy(&resolved_digest);

            if *method == Method::HEAD {
                let Ok(Some(manifest_len)) = service
                    .content_len_on_demand(&policy.domain, &mmeta.content_ref)
                    .await
                else {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                };
                let mut r = status_response(StatusCode::OK, &ct, Vec::new());
                add_oci_api_version(&mut r);
                set_header(&mut r, header::CONTENT_LENGTH, &manifest_len.to_string());
                set_header(
                    &mut r,
                    HeaderName::from_static("docker-content-digest"),
                    &digest_str,
                );
                return r;
            }
            let Ok(Some(bytes)) = service
                .read_content_bytes_on_demand(&policy.domain, &mmeta.content_ref)
                .await
            else {
                return oci_error_from_domain(OciError::ManifestUnknown);
            };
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
        Method::PUT => {
            let parsed = match parse_manifest_metadata(body) {
                Ok(m) => m,
                Err(err) => return oci_error_from_domain(err),
            };
            let media_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.split(';').next().unwrap_or(s).trim().as_bytes().to_vec())
                .filter(|v| !v.is_empty())
                .or(parsed.media_type)
                .unwrap_or_else(|| DEFAULT_MEDIA_TYPE.to_vec());

            let computed_digest = OciNames::digest_of(body);
            if is_digest {
                if reference.as_bytes() != computed_digest.as_slice() {
                    return oci_error_from_domain(OciError::DigestInvalid);
                }
            } else if !OciNames::valid_tag(reference.as_bytes()) {
                return oci_error_from_domain(OciError::TagInvalid);
            }

            if let Some(ref subj) = parsed.subject {
                if OciNames::parse_digest(subj).is_none() || subj == &computed_digest {
                    return oci_error_from_domain(OciError::DigestInvalid);
                }
                if !parsed.manifest_refs.is_empty() {
                    return oci_error_from_domain(OciError::Denied);
                }
            }

            // Validate every referenced blob digest exists in THIS repository.
            let mut blob_hashes = Vec::with_capacity(parsed.refs.len());
            for ref_d in &parsed.refs {
                let Some(h) = OciNames::parse_digest(ref_d) else {
                    return oci_error_from_domain(OciError::ManifestBlobUnknown);
                };
                if lookup_live_repo_blob_meta(
                    service,
                    &policy.domain,
                    policy,
                    repo.as_bytes(),
                    &h,
                    now,
                )
                .await
                .is_none()
                {
                    return oci_error_from_domain(OciError::ManifestBlobUnknown);
                }
                blob_hashes.push(h);
            }

            // Validate every child manifest ref exists and is not itself an index.
            for child in &parsed.manifest_refs {
                if OciNames::parse_digest(child).is_none() {
                    return oci_error_from_domain(OciError::DigestInvalid);
                }
                if child == &computed_digest {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                }
                let Some(child_meta) = lookup_live_manifest_meta(
                    service,
                    &policy.domain,
                    policy,
                    repo.as_bytes(),
                    child,
                    now,
                )
                .await
                else {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                };
                if !child_meta.manifest_refs.is_empty() {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                }
            }
            if !parsed.manifest_refs.is_empty()
                && is_manifest_referenced_by_index(
                    service,
                    &policy.domain,
                    policy,
                    repo.as_bytes(),
                    &computed_digest,
                    now,
                )
                .await
            {
                return oci_error_from_domain(OciError::Denied);
            }

            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Oci, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };
            let mut pack_writer = service.open_surface_pack_writer(&policy.domain, writer.clone());
            let Ok((cref, total_size)) = pack_writer
                .write_content_stream(std::io::Cursor::new(body))
                .await
            else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };
            let stored_meta = ManifestMeta {
                media_type: media_type.clone(),
                content_ref: cref,
                blob_refs: blob_hashes,
                manifest_refs: parsed.manifest_refs,
                subject: parsed.subject.clone(),
            };
            let Some(encoded_mmeta) = encode_manifest_meta(&stored_meta) else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };

            let manifest_k = manifest_key(repo.as_bytes(), &computed_digest);
            let manifest_attested_at =
                next_oci_attested_at(service, &policy.domain, policy, &manifest_k, now).await;

            let mut entries = vec![mk_oci_wal_entry(
                &manifest_k,
                oci_manifest_content_id(body),
                encoded_mmeta,
                manifest_attested_at,
            )];
            if !is_digest {
                let tag_k = tag_key(repo.as_bytes(), reference.as_bytes());
                let tag_attested_at =
                    next_oci_attested_at(service, &policy.domain, policy, &tag_k, now).await;
                let tag_meta = encode_tag_meta(&computed_digest);
                entries.push(mk_oci_wal_entry(
                    &tag_k,
                    oci_tag_content_id(&computed_digest),
                    tag_meta,
                    tag_attested_at,
                ));
            }
            if let Some(subj) = parsed.subject {
                let rmeta = ReferrerMeta {
                    size: total_size,
                    media_type,
                };
                let encoded_rmeta = encode_referrer_meta_with_artifact_type(
                    &rmeta,
                    parsed.artifact_type.as_deref(),
                );
                entries.push(mk_oci_wal_entry(
                    &referrer_key(repo.as_bytes(), &subj, &computed_digest),
                    oci_referrer_content_id(&encoded_rmeta),
                    encoded_rmeta,
                    manifest_attested_at,
                ));
            }

            let Ok(uploaded_packs) = pack_writer.finish_with_indexes().await else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };
            if service
                .publish_surface_delta(
                    &policy.domain,
                    &bundle,
                    &writer,
                    entries,
                    uploaded_packs,
                    now,
                )
                .await
                .is_err()
            {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            }

            let digest_str = String::from_utf8_lossy(&computed_digest);
            let mut r = status_response(StatusCode::CREATED, "application/json", Vec::new());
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
        Method::DELETE => {
            let Ok((bundle, writer)) = service
                .resolve_surface_writer(SurfaceId::Oci, &policy.domain, now)
                .await
            else {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            };
            let mut entries = Vec::new();
            if is_digest {
                let mkey = manifest_key(repo.as_bytes(), reference.as_bytes());
                let Some((existing_rec, _)) = service
                    .lookup_surface_record(&policy.domain, policy, OCI_NAMESPACE, &mkey, now)
                    .await
                else {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                };
                let Some(mmeta) = decode_manifest_meta(&existing_rec.val.metadata) else {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                };
                if is_manifest_referenced_by_tag(
                    service,
                    &policy.domain,
                    policy,
                    repo.as_bytes(),
                    reference.as_bytes(),
                    now,
                )
                .await
                    || is_manifest_referenced_by_index(
                        service,
                        &policy.domain,
                        policy,
                        repo.as_bytes(),
                        reference.as_bytes(),
                        now,
                    )
                    .await
                {
                    return oci_error_from_domain(OciError::Denied);
                }
                let tomb_at = now.max(existing_rec.val.attested_at.saturating_add(1));
                entries.push(WalEntry {
                    ns: OCI_NAMESPACE.to_vec(),
                    key: mkey,
                    content_id: GENESIS_HASH,
                    metadata: Vec::new(),
                    attested_at: tomb_at,
                    kind: EntryKind::Tombstone,
                });
                if let Some(subj) = mmeta.subject {
                    entries.push(WalEntry {
                        ns: OCI_NAMESPACE.to_vec(),
                        key: referrer_key(repo.as_bytes(), &subj, reference.as_bytes()),
                        content_id: GENESIS_HASH,
                        metadata: Vec::new(),
                        attested_at: tomb_at,
                        kind: EntryKind::Tombstone,
                    });
                }
            } else {
                if !OciNames::valid_tag(reference.as_bytes()) {
                    return oci_error_from_domain(OciError::TagInvalid);
                }
                let tkey = tag_key(repo.as_bytes(), reference.as_bytes());
                let Some((existing_rec, _)) = service
                    .lookup_surface_record(&policy.domain, policy, OCI_NAMESPACE, &tkey, now)
                    .await
                else {
                    return oci_error_from_domain(OciError::ManifestUnknown);
                };
                let tomb_at = now.max(existing_rec.val.attested_at.saturating_add(1));
                entries.push(WalEntry {
                    ns: OCI_NAMESPACE.to_vec(),
                    key: tkey,
                    content_id: GENESIS_HASH,
                    metadata: Vec::new(),
                    attested_at: tomb_at,
                    kind: EntryKind::Tombstone,
                });
            }
            if service
                .publish_surface_delta(&policy.domain, &bundle, &writer, entries, Vec::new(), now)
                .await
                .is_err()
            {
                return persistence_failure_response(SurfaceId::Oci, &policy.domain);
            }
            let mut r = status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
            add_oci_api_version(&mut r);
            r
        }
        _ => oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "method not allowed on manifest",
        ),
    }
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

pub(super) fn oci_error_response(status: StatusCode, code: &str, message: &str) -> Response<Body> {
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
