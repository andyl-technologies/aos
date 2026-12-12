//! Nix binary-cache HTTP surface adapter for `terraned`.
//!
//! Routes `/nix-cache-info`, `/<hash>.narinfo`, and `/nar/<hash>.nar[.zst|.xz]`
//! requests into [`terrane_surfaces::nix::request`], enforcing per-surface
//! authorization and configured upload staging retention.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use terrane_authz::Verb;
use terrane_format::domain::Domain;
use terrane_surfaces::nix::{self, ProductionDecompressor};

use super::auth::{SurfaceAuthContext, auth_error_http_for_policy, check_auth, status_response};
use super::{SurfaceId, SurfaceRegistry, SurfaceWriter};

impl SurfaceRegistry {
    /// Handles one HTTP request routed to the Nix binary-cache surface.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_nix<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
        writer_out: &mut Option<SurfaceWriter>,
    ) -> Response<Body>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        let required_verb = match *method {
            Method::PUT | Method::DELETE => Verb::Commit,
            _ => Verb::Read,
        };
        if let Err(err) = check_auth(
            SurfaceId::Nix,
            &self.nix_policy,
            required_verb,
            method,
            raw_target,
            headers,
            body,
            auth,
            writer_out,
        ) {
            return auth_error_http_for_policy(err, &self.nix_policy);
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

        let decompressor = ProductionDecompressor::default();
        let mut ticked = nix::tick(auth.now, self.nix_state.clone());
        let age = u128::from(self.effective_staging_age(SurfaceId::Nix));
        let now_u128 = u128::from(auth.now);
        ticked
            .nars
            .retain(|(_, _, at)| now_u128 < u128::from(*at) + age);
        ticked
            .infos
            .retain(|(_, at)| now_u128 < u128::from(*at) + age);

        let (resp, next_state) = nix::request(
            &self.nix_config,
            &mut self.nix_contents,
            &decompressor,
            nix_method,
            raw_path.as_bytes(),
            body,
            ticked,
        );
        self.nix_state = next_state;

        let status =
            StatusCode::from_u16(resp.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let content_type = if raw_path == "/nix-cache-info" {
            "text/x-nix-cache-info"
        } else if raw_path.ends_with(".narinfo") {
            "text/x-nix-narinfo"
        } else {
            "application/x-nix-archive"
        };

        let head_len: Option<u64> = if resp == nix::Response::Present {
            match nix::parse_target(raw_path.as_bytes()) {
                Some(nix::Target::CacheInfo) => {
                    Some(nix::cache_info(&self.nix_config).len() as u64)
                }
                Some(nix::Target::Narinfo(hash)) => {
                    nix::get_narinfo(&self.nix_contents, &self.nix_state.tree, &hash)
                        .map(|b| b.len() as u64)
                }
                Some(nix::Target::Nar { nar_hash, .. }) => self.nix_state.nar_index.nar_size(
                    &self.nix_config,
                    &self.nix_contents,
                    &self.nix_state.tree,
                    &nar_hash,
                ),
                None => None,
            }
        } else {
            None
        };

        let resp_body = match resp {
            nix::Response::Ok(bytes) => bytes,
            nix::Response::Present
            | nix::Response::Done
            | nix::Response::Absent
            | nix::Response::Refused(_)
            | nix::Response::Unsupported => Vec::new(),
        };

        let mut response = status_response(status, content_type, resp_body);
        if let Some(len) = head_len
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            response.headers_mut().insert(header::CONTENT_LENGTH, val);
        }
        response
    }
}
