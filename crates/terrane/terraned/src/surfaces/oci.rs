//! OCI Distribution Spec v1.1 HTTP surface adapter for `terraned`.
//!
//! Handles `/v2/`, tag listings, referrers, monolithic and chunked blob
//! uploads, cross-repository mounts, blob fetches/deletes, and manifest
//! operations over the canonical OCI Terrane tree.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use serde_json::json;
use terrane_authz::Verb;
use terrane_catalog::GENESIS_HASH;
use terrane_core::ident::hex_encode;
use terrane_surfaces::oci::{
    self, Call as OciCall, DEFAULT_MEDIA_TYPE, OciError, OciNames, Reference as OciReference,
    Request as OciRequest, Response as OciResponse, parse_manifest_metadata,
};

use super::auth::{
    AuthCheckError, SurfaceAuthContext, check_auth, parse_query_params, set_header, status_response,
};
use super::{
    MAX_UPLOAD_SESSIONS_PER_SURFACE, OciUploadSession, SurfaceId, SurfaceRegistry, SurfaceWriter,
};

impl SurfaceRegistry {
    /// Handles one HTTP request routed to the OCI Distribution Spec v1.1 surface.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_oci(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
        writer_out: &mut Option<SurfaceWriter>,
        restored_upload_out: &mut Option<(String, OciUploadSession)>,
    ) -> Response<Body> {
        self.prune_expired(auth.now);

        let required_verb = match *method {
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE => Verb::Commit,
            _ => Verb::Read,
        };

        if let Err(err) = check_auth(
            SurfaceId::Oci,
            &self.oci_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
            writer_out,
        ) {
            if self.oci_policy.hide_existence {
                return oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "not found");
            }
            return match err {
                AuthCheckError::Unauthenticated => oci_error_response(
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "authentication required",
                ),
                AuthCheckError::Forbidden => oci_error_response(
                    StatusCode::FORBIDDEN,
                    "DENIED",
                    "requested access is denied",
                ),
            };
        }

        if !matches!(
            *method,
            Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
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
            return self.handle_oci_tags_list(method, repo, raw_query);
        }

        // Referrers API: GET /v2/<repo>/referrers/<digest>
        if let Some((repo, digest)) = rest.rsplit_once("/referrers/") {
            return self.handle_oci_referrers(method, repo, digest);
        }

        let writer_token_id = writer_out.as_ref().map_or(GENESIS_HASH, |w| w.token_id);
        let origin_claims: Vec<(Vec<u8>, Vec<u8>)> = writer_out
            .as_ref()
            .map_or_else(Vec::new, |w| w.origin_claims.clone());

        // Blob upload initiation: POST /v2/<repo>/blobs/uploads/ (or /blobs/uploads)
        if let Some(repo) = rest
            .strip_suffix("/blobs/uploads/")
            .or_else(|| rest.strip_suffix("/blobs/uploads"))
        {
            return self.handle_oci_blob_upload_start(
                method,
                repo,
                raw_query,
                body,
                auth.now,
                auth.nonce,
                writer_token_id,
                &origin_claims,
            );
        }

        // Active upload session operations: PATCH / PUT / GET / DELETE /v2/<repo>/blobs/uploads/<uuid>
        if let Some((repo, uuid)) = rest.rsplit_once("/blobs/uploads/") {
            return self.handle_oci_blob_upload_session(
                method,
                repo,
                uuid,
                raw_query,
                body,
                writer_token_id,
                &origin_claims,
                restored_upload_out,
            );
        }

        // Blob access: GET | HEAD | DELETE /v2/<repo>/blobs/<digest>
        if let Some((repo, digest)) = rest.rsplit_once("/blobs/") {
            return self.handle_oci_blob(method, repo, digest, writer_token_id, &origin_claims);
        }

        // Manifest operations: GET | HEAD | PUT | DELETE /v2/<repo>/manifests/<ref>
        if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
            return self.handle_oci_manifest(
                method,
                repo,
                reference,
                headers,
                body,
                writer_token_id,
                &origin_claims,
            );
        }

        oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown OCI route")
    }

    fn handle_oci_tags_list(&self, method: &Method, repo: &str, raw_query: &str) -> Response<Body> {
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
        let mut tags: Vec<String> = oci::tags_list(&self.oci_state, repo.as_bytes())
            .into_iter()
            .map(|t| String::from_utf8_lossy(&t).into_owned())
            .collect();
        let params = parse_query_params(raw_query);
        if let Some(last) = params.get("last") {
            tags.retain(|t| t.as_str() > last.as_str());
        }
        if let Some(n_raw) = params.get("n")
            && let Ok(n) = n_raw.parse::<usize>()
        {
            tags.truncate(n);
        }
        let payload = json!({ "name": repo, "tags": tags });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut resp = status_response(StatusCode::OK, "application/json", bytes);
        add_oci_api_version(&mut resp);
        resp
    }

    fn handle_oci_referrers(
        &mut self,
        method: &Method,
        repo: &str,
        digest: &str,
    ) -> Response<Body> {
        if *method != Method::GET {
            return oci_error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "only GET allowed on referrers",
            );
        }
        let call = OciCall {
            repo: repo.as_bytes().to_vec(),
            request: OciRequest::Referrers {
                subject: digest.as_bytes().to_vec(),
            },
        };
        let (resp, _) = oci::serve(&call, &self.oci_state, GENESIS_HASH, &[]);
        match resp {
            OciResponse::Referrers(refs) => {
                let descriptors: Vec<serde_json::Value> = refs
                    .into_iter()
                    .map(|r| {
                        json!({
                            "mediaType": String::from_utf8_lossy(&r.media_type),
                            "digest": String::from_utf8_lossy(&r.digest),
                            "size": r.size,
                        })
                    })
                    .collect();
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
                http_resp
            }
            OciResponse::Refused(err) => oci_error_from_domain(err),
            _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_oci_blob_upload_start(
        &mut self,
        method: &Method,
        repo: &str,
        raw_query: &str,
        body: &[u8],
        now: u64,
        nonce: [u8; 16],
        writer_token_id: terrane_core::base::Digest,
        origin_claims: &[(Vec<u8>, Vec<u8>)],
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
            let call = OciCall {
                repo: repo.as_bytes().to_vec(),
                request: OciRequest::MountBlob {
                    source: from_repo.as_bytes().to_vec(),
                    digest: mount_digest.as_bytes().to_vec(),
                },
            };
            let (resp, _) = oci::serve(&call, &self.oci_state, writer_token_id, origin_claims);
            return match resp {
                OciResponse::Mounted => {
                    let mut r =
                        status_response(StatusCode::CREATED, "application/json", Vec::new());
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
                    r
                }
                OciResponse::UploadFallback => self.start_oci_upload_session(repo, now, nonce),
                OciResponse::Refused(err) => oci_error_from_domain(err),
                _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
            };
        }

        // Monolithic upload: POST /v2/<repo>/blobs/uploads/?digest=<digest>
        if let Some(digest) = params.get("digest") {
            let call = OciCall {
                repo: repo.as_bytes().to_vec(),
                request: OciRequest::PutBlob {
                    digest: digest.as_bytes().to_vec(),
                    bytes: body.to_vec(),
                },
            };
            let (resp, next_state) =
                oci::serve(&call, &self.oci_state, writer_token_id, origin_claims);
            return match resp {
                OciResponse::Created(created) => {
                    self.oci_state = next_state;
                    let digest_str = String::from_utf8_lossy(&created);
                    let mut r =
                        status_response(StatusCode::CREATED, "application/json", Vec::new());
                    add_oci_api_version(&mut r);
                    set_header(
                        &mut r,
                        header::LOCATION,
                        &format!("/v2/{repo}/blobs/{digest_str}"),
                    );
                    set_header(
                        &mut r,
                        HeaderName::from_static("docker-content-digest"),
                        &digest_str,
                    );
                    r
                }
                OciResponse::Refused(err) => oci_error_from_domain(err),
                _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
            };
        }

        self.start_oci_upload_session(repo, now, nonce)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_oci_blob_upload_session(
        &mut self,
        method: &Method,
        repo: &str,
        uuid: &str,
        raw_query: &str,
        body: &[u8],
        writer_token_id: terrane_core::base::Digest,
        origin_claims: &[(Vec<u8>, Vec<u8>)],
        restored_upload_out: &mut Option<(String, OciUploadSession)>,
    ) -> Response<Body> {
        if !OciNames::valid_repo(repo.as_bytes()) {
            return oci_error_from_domain(OciError::NameInvalid);
        }
        match *method {
            Method::GET => {
                let Some(session) = self.oci_uploads.get(uuid) else {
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
                let range = format_upload_range(session.data.len());
                let mut r = status_response(StatusCode::NO_CONTENT, "application/json", Vec::new());
                add_oci_api_version(&mut r);
                set_header(&mut r, HeaderName::from_static("docker-upload-uuid"), uuid);
                set_header(&mut r, header::RANGE, &range);
                r
            }
            Method::PATCH => {
                let max_pack = self.max_pack;
                let Some(session) = self.oci_uploads.get_mut(uuid) else {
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
                if session.data.len().saturating_add(body.len()) > max_pack {
                    return oci_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "SIZE_INVALID",
                        "upload exceeds maximum allowed size",
                    );
                }
                session.data.extend_from_slice(body);
                let range = format_upload_range(session.data.len());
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
                let Some(session) = self.oci_uploads.get(uuid) else {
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
                if session.data.len().saturating_add(body.len()) > self.max_pack {
                    return oci_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "SIZE_INVALID",
                        "upload exceeds maximum allowed size",
                    );
                }
                let mut combined = session.data.clone();
                combined.extend_from_slice(body);
                let call = OciCall {
                    repo: repo.as_bytes().to_vec(),
                    request: OciRequest::PutBlob {
                        digest: digest.as_bytes().to_vec(),
                        bytes: combined,
                    },
                };
                let (resp, next_state) =
                    oci::serve(&call, &self.oci_state, writer_token_id, origin_claims);
                match resp {
                    OciResponse::Created(created) => {
                        self.oci_state = next_state;
                        if let Some(removed) = self.oci_uploads.remove(uuid) {
                            *restored_upload_out = Some((uuid.to_owned(), removed));
                        }
                        let digest_str = String::from_utf8_lossy(&created);
                        let mut r =
                            status_response(StatusCode::CREATED, "application/json", Vec::new());
                        add_oci_api_version(&mut r);
                        set_header(
                            &mut r,
                            header::LOCATION,
                            &format!("/v2/{repo}/blobs/{digest_str}"),
                        );
                        set_header(
                            &mut r,
                            HeaderName::from_static("docker-content-digest"),
                            &digest_str,
                        );
                        r
                    }
                    OciResponse::Refused(err) => oci_error_from_domain(err),
                    _ => oci_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "UNKNOWN",
                        "unexpected",
                    ),
                }
            }
            Method::DELETE => {
                if self
                    .oci_uploads
                    .get(uuid)
                    .is_some_and(|session| session.repo == repo)
                {
                    self.oci_uploads.remove(uuid);
                    let mut r =
                        status_response(StatusCode::NO_CONTENT, "application/json", Vec::new());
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

    fn handle_oci_blob(
        &mut self,
        method: &Method,
        repo: &str,
        digest: &str,
        writer_token_id: terrane_core::base::Digest,
        origin_claims: &[(Vec<u8>, Vec<u8>)],
    ) -> Response<Body> {
        let request = match *method {
            Method::HEAD => OciRequest::HeadBlob {
                digest: digest.as_bytes().to_vec(),
            },
            Method::GET => OciRequest::GetBlob {
                digest: digest.as_bytes().to_vec(),
            },
            Method::DELETE => OciRequest::DeleteBlob {
                digest: digest.as_bytes().to_vec(),
            },
            _ => {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "method not allowed on blob",
                );
            }
        };
        let call = OciCall {
            repo: repo.as_bytes().to_vec(),
            request,
        };
        let (resp, next_state) = oci::serve(&call, &self.oci_state, writer_token_id, origin_claims);
        match resp {
            OciResponse::Found(size) => {
                let mut r = status_response(StatusCode::OK, "application/octet-stream", Vec::new());
                add_oci_api_version(&mut r);
                set_header(&mut r, header::CONTENT_LENGTH, &size.to_string());
                set_header(
                    &mut r,
                    HeaderName::from_static("docker-content-digest"),
                    digest,
                );
                r
            }
            OciResponse::Blob(bytes) => {
                let len = bytes.len();
                let mut r = status_response(StatusCode::OK, "application/octet-stream", bytes);
                add_oci_api_version(&mut r);
                set_header(&mut r, header::CONTENT_LENGTH, &len.to_string());
                set_header(
                    &mut r,
                    HeaderName::from_static("docker-content-digest"),
                    digest,
                );
                r
            }
            OciResponse::Deleted => {
                self.oci_state = next_state;
                let mut r = status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
                add_oci_api_version(&mut r);
                r
            }
            OciResponse::Refused(err) => oci_error_from_domain(err),
            _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_oci_manifest(
        &mut self,
        method: &Method,
        repo: &str,
        reference: &str,
        headers: &HeaderMap,
        body: &[u8],
        writer_token_id: terrane_core::base::Digest,
        origin_claims: &[(Vec<u8>, Vec<u8>)],
    ) -> Response<Body> {
        let is_digest = OciNames::parse_digest(reference.as_bytes()).is_some();
        let oci_ref = if is_digest {
            OciReference::Digest(reference.as_bytes().to_vec())
        } else {
            OciReference::Tag(reference.as_bytes().to_vec())
        };

        let request = match *method {
            Method::HEAD => OciRequest::HeadManifest { reference: oci_ref },
            Method::GET => OciRequest::GetManifest { reference: oci_ref },
            Method::PUT => {
                let meta = match parse_manifest_metadata(body) {
                    Ok(m) => m,
                    Err(err) => return oci_error_from_domain(err),
                };
                let media_type = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.split(';').next().unwrap_or(s).trim().as_bytes().to_vec())
                    .filter(|v| !v.is_empty())
                    .or(meta.media_type)
                    .unwrap_or_else(|| DEFAULT_MEDIA_TYPE.to_vec());
                OciRequest::PutManifest {
                    reference: oci_ref,
                    bytes: body.to_vec(),
                    media_type,
                    refs: meta.refs,
                    manifest_refs: meta.manifest_refs,
                    subject: meta.subject,
                }
            }
            Method::DELETE => {
                if is_digest {
                    OciRequest::DeleteManifest {
                        digest: reference.as_bytes().to_vec(),
                    }
                } else {
                    OciRequest::DeleteTag {
                        name: reference.as_bytes().to_vec(),
                    }
                }
            }
            _ => {
                return oci_error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "method not allowed on manifest",
                );
            }
        };

        let call = OciCall {
            repo: repo.as_bytes().to_vec(),
            request,
        };
        let (resp, next_state) = oci::serve(&call, &self.oci_state, writer_token_id, origin_claims);
        match resp {
            OciResponse::ManifestHead {
                digest,
                size,
                media_type,
            } => {
                let ct = String::from_utf8(media_type)
                    .unwrap_or_else(|_| String::from_utf8_lossy(DEFAULT_MEDIA_TYPE).into_owned());
                let digest_str = String::from_utf8_lossy(&digest);
                let mut r = status_response(StatusCode::OK, &ct, Vec::new());
                add_oci_api_version(&mut r);
                set_header(&mut r, header::CONTENT_LENGTH, &size.to_string());
                set_header(
                    &mut r,
                    HeaderName::from_static("docker-content-digest"),
                    &digest_str,
                );
                r
            }
            OciResponse::Manifest {
                digest,
                bytes,
                media_type,
            } => {
                let ct = String::from_utf8(media_type)
                    .unwrap_or_else(|_| String::from_utf8_lossy(DEFAULT_MEDIA_TYPE).into_owned());
                let digest_str = String::from_utf8_lossy(&digest);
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
            OciResponse::Created(digest) => {
                self.oci_state = next_state;
                let digest_str = String::from_utf8_lossy(&digest);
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
            OciResponse::Deleted => {
                self.oci_state = next_state;
                let mut r = status_response(StatusCode::ACCEPTED, "application/json", Vec::new());
                add_oci_api_version(&mut r);
                r
            }
            OciResponse::Refused(err) => oci_error_from_domain(err),
            _ => oci_error_response(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "unexpected"),
        }
    }

    fn start_oci_upload_session(
        &mut self,
        repo: &str,
        now: u64,
        nonce: [u8; 16],
    ) -> Response<Body> {
        if self.oci_uploads.len() >= MAX_UPLOAD_SESSIONS_PER_SURFACE {
            return oci_error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "TOOMANYREQUESTS",
                "too many active upload sessions",
            );
        }
        let uuid = format!("upload-{}", hex_encode(&nonce));
        self.oci_uploads.insert(
            uuid.clone(),
            OciUploadSession {
                repo: repo.to_owned(),
                data: Vec::new(),
                created_at: now,
            },
        );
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
