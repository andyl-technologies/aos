//! GitHub Actions Cache v1/v2 surface adapter (Twirp JSON/Protobuf, Azure
//! BlockBlob XML uploads, and legacy v1 lookup) for `terraned`.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode, header};
use prost::Message as _;
use serde::Deserialize;
use serde_json::json;
use terrane_authz::Verb;
use terrane_format::domain::Domain;
use terrane_surfaces::actions;

use super::auth::{
    SurfaceAuthContext, auth_error_http, check_auth, parse_query_params, set_header,
    status_response,
};
use super::{
    ActionsDownloadEntry, ActionsUploadSession, MAX_UPLOAD_SESSIONS_PER_SURFACE, SurfaceId,
    SurfaceRegistry, SurfaceWriter,
};

/// Maximum number of active Actions download tokens retained in memory.
const MAX_ACTIONS_DOWNLOADS: usize = 4096;

impl SurfaceRegistry {
    /// Handles one HTTP request routed to the GitHub Actions Cache surface.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_actions<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
        writer_out: &mut Option<SurfaceWriter>,
        restored_upload_out: &mut Option<(u64, ActionsUploadSession)>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        self.prune_expired(auth.now);

        let required_verb = match raw_path {
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
            | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
                Verb::Commit
            }
            p if p.starts_with("/_terrane/actions-upload/") => Verb::Commit,
            _ => Verb::Read,
        };

        if let Err(err) = check_auth(
            SurfaceId::Actions,
            &self.actions_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
            writer_out,
        ) {
            return auth_error_http(err);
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

        if raw_path == "/_apis/artifactcache/cache" {
            return self.handle_actions_legacy_lookup(method, raw_query, auth.now);
        }

        if let Some(id_str) = raw_path.strip_prefix("/_terrane/actions-download/") {
            return self.handle_actions_download(method, id_str);
        }

        if let Some(id_str) = raw_path.strip_prefix("/_terrane/actions-upload/") {
            return self.handle_actions_block_upload(method, id_str, raw_query, body);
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
                self.handle_twirp_create(is_proto, body, auth.now)
            }
            "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
                self.handle_twirp_finalize(is_proto, body, auth.now, restored_upload_out)
            }
            "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL" => {
                self.handle_twirp_get_download_url(is_proto, body, auth.now)
            }
            _ => twirp_error(
                StatusCode::NOT_FOUND,
                "unimplemented",
                "unknown Twirp method",
            ),
        }
    }

    fn handle_actions_legacy_lookup(
        &mut self,
        method: &Method,
        raw_query: &str,
        now: u64,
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
        match matched {
            Some(matched_key) => {
                let dl_id = self.allocate_actions_download(
                    version_bytes.to_vec(),
                    matched_key.clone(),
                    now,
                );
                let payload = json!({
                    "cacheKey": String::from_utf8_lossy(&matched_key),
                    "version": version,
                    "archiveLocation": format!("/_terrane/actions-download/{dl_id}"),
                });
                let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                status_response(StatusCode::OK, "application/json", bytes)
            }
            None => status_response(StatusCode::NO_CONTENT, "application/json", Vec::new()),
        }
    }

    fn handle_actions_download(&self, method: &Method, id_str: &str) -> Response<Body> {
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
        let Some(entry) = self.actions_downloads.get(&id) else {
            return status_response(StatusCode::NOT_FOUND, "application/json", Vec::new());
        };
        match actions::project_entry(
            &self.actions_contents,
            &self.actions_tree,
            &entry.version,
            &entry.norm_key,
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
        }
    }

    fn handle_actions_block_upload(
        &mut self,
        method: &Method,
        id_str: &str,
        raw_query: &str,
        body: &[u8],
    ) -> Response<Body> {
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
        let max_pack = self.max_pack;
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
                session.staged_bytes = next_total;
                session.block_sizes.insert(block_id.clone(), body.len());
                if !session.staged_order.iter().any(|b| b == &block_id) {
                    session.staged_order.push(block_id.clone());
                }
                session.upload.stage_block(block_id, body.to_vec());
                status_response(StatusCode::CREATED, "application/xml", Vec::new())
            }
            Some("blocklist") => {
                let Some(list) = parse_azure_block_list_xml(body) else {
                    return status_response(StatusCode::BAD_REQUEST, "application/xml", Vec::new());
                };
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
                session.staged_bytes = next_total;
                session.block_sizes.insert(block_id.clone(), body.len());
                session.upload.stage_block(block_id.clone(), body.to_vec());
                session.block_list = Some(vec![block_id]);
                status_response(StatusCode::CREATED, "application/xml", Vec::new())
            }
            _ => status_response(StatusCode::BAD_REQUEST, "application/json", Vec::new()),
        }
    }

    fn handle_twirp_create(&mut self, is_proto: bool, body: &[u8], now: u64) -> Response<Body> {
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
        match actions::reserve(
            &self.actions_contents,
            &self.actions_tree,
            version.as_bytes(),
            key.as_bytes(),
        ) {
            Ok(upload) => {
                let norm_key = actions::normalize_key(key.as_bytes());
                self.actions_uploads.retain(|_, s| {
                    !(s.upload.version == version.as_bytes()
                        && actions::normalize_key(&s.upload.key) == norm_key)
                });
                if self.actions_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE {
                    return twirp_error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "resource_exhausted",
                        "too many active upload sessions",
                    );
                }
                let id = self.next_actions_id;
                self.next_actions_id = self.next_actions_id.saturating_add(1);
                self.actions_uploads.insert(
                    id,
                    ActionsUploadSession {
                        upload,
                        block_list: None,
                        staged_order: Vec::new(),
                        block_sizes: BTreeMap::new(),
                        staged_bytes: 0,
                        created_at: now,
                    },
                );
                let signed_upload_url = format!("/_terrane/actions-upload/{id}");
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
            Err(actions::ActionsError::AlreadyExists) => {
                if is_proto {
                    let msg = TwirpCreateCacheEntryResponse {
                        ok: false,
                        signed_upload_url: String::new(),
                    };
                    status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec())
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

    fn handle_twirp_finalize(
        &mut self,
        is_proto: bool,
        body: &[u8],
        now: u64,
        restored_upload_out: &mut Option<(u64, ActionsUploadSession)>,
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
            .clone()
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
                    .insert((version.into_bytes(), norm_key), now);
                *restored_upload_out = Some((upload_id, session));
                if is_proto {
                    let msg = TwirpFinalizeCacheEntryResponse {
                        ok: true,
                        entry_id: i64::try_from(upload_id).unwrap_or(i64::MAX),
                    };
                    status_response(StatusCode::OK, "application/protobuf", msg.encode_to_vec())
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

    fn handle_twirp_get_download_url(
        &mut self,
        is_proto: bool,
        body: &[u8],
        now: u64,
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
                let dl_id = self.allocate_actions_download(
                    version_bytes.to_vec(),
                    matched_key.clone(),
                    now,
                );
                let matched_str = String::from_utf8_lossy(&matched_key).into_owned();
                let signed_download_url = format!("/_terrane/actions-download/{dl_id}");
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

    fn allocate_actions_download(&mut self, version: Vec<u8>, norm_key: Vec<u8>, now: u64) -> u64 {
        while self.actions_downloads.len() >= MAX_ACTIONS_DOWNLOADS {
            let oldest_id = self
                .actions_downloads
                .iter()
                .min_by_key(|(id, entry)| (entry.created_at, **id))
                .map(|(&id, _)| id);
            match oldest_id {
                Some(evict_id) => {
                    self.actions_downloads.remove(&evict_id);
                }
                None => break,
            }
        }
        let id = self.next_actions_id;
        self.next_actions_id = self.next_actions_id.saturating_add(1);
        self.actions_downloads.insert(
            id,
            ActionsDownloadEntry {
                version,
                norm_key,
                created_at: now,
            },
        );
        id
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

pub(super) fn twirp_error(status: StatusCode, code: &str, msg: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(&json!({
        "code": code,
        "msg": msg,
    }))
    .unwrap_or_default();
    status_response(status, "application/json", bytes)
}
