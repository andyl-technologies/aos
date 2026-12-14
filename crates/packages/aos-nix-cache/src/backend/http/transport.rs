//! Shared HTTP transport state, protocol mode tracking, header injection,
//! and cache URL builders for [`super::HttpBackend`].

use std::sync::{Arc, RwLock};

use anyhow::Result;
use aos_transfer::{TransferEngine, TransferRequest};

use crate::backend::TransferOptions;

/// Active HTTP protocol mode negotiated for an [`super::HttpBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HttpMode {
    /// Standard Nix binary cache (or unauthenticated HTTP origin).
    Generic,
    /// Standalone AOS build/cache server supporting `/query-missing` and `/upload-pack`.
    AosServer,
    /// AOS Hub control plane using typed upload admission and optional multipart v1.
    Hub { multipart_v1: bool },
}

/// Shared HTTP transport metadata and request helpers used by all three modes.
pub(super) struct HttpTransport {
    pub(super) engine: Arc<TransferEngine>,
    /// Cache base URL without a trailing slash; for AOS servers this includes
    /// the view path (e.g. `http://host:15000/default`).
    pub(super) base_url: String,
    /// Scheme + host[:port] only — auth and Connect-JSON Hub routes live at
    /// the root, not under the view path encoded in `base_url`.
    pub(super) origin: String,
    /// Extra headers added to every request targeting this origin.
    pub(super) headers: Vec<(String, String)>,
    /// Active HTTP protocol mode negotiated for this origin.
    pub(super) mode: RwLock<HttpMode>,
    #[cfg(unix)]
    pub(super) direct_options: aos_hub_client::DirectUploadOptions,
    #[cfg(unix)]
    pub(super) legacy_direct_bearer:
        tokio::sync::OnceCell<tokio::sync::Mutex<aos_hub_client::PinnedLegacyBearer>>,
    /// Configured transport and streaming tuning options.
    pub(super) transfer: TransferOptions,
}

impl HttpTransport {
    pub(super) fn current_mode(&self) -> HttpMode {
        self.mode
            .read()
            .map(|guard| *guard)
            .unwrap_or_else(|poisoned| *poisoned.into_inner())
    }

    pub(super) fn set_mode(&self, mode: HttpMode) {
        let mut guard = self
            .mode
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = mode;
    }

    pub(super) fn is_hub(&self) -> bool {
        matches!(self.current_mode(), HttpMode::Hub { .. })
    }

    /// Appends the backend's extra headers to a request.
    pub(super) async fn add_headers(&self, mut req: TransferRequest) -> Result<TransferRequest> {
        for (k, v) in &self.headers {
            req.headers.push((k.clone(), v.clone()));
        }
        #[cfg(not(unix))]
        {
            req = self.guard_unsupported_hub_upload(req).await?;
        }
        #[cfg(unix)]
        if let Some(bearer) = self.legacy_direct_bearer.get() {
            let mut bearer = bearer.lock().await;
            let token = self
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, value)| aos_core::net::extract_bearer_token(value))
                .map(str::to_owned)
                .or_else(|| match self.engine.auth().get(&self.origin) {
                    Some(aos_transfer::Credential::Bearer { ref token, .. }) => Some(token.clone()),
                    _ => None,
                })
                .ok_or_else(|| anyhow::anyhow!("legacy Hub credential renewal is unavailable"))?;
            let hub = aos_hub_client::HubClient::connect_with_token(&self.origin, &token)?;
            bearer.refresh(&hub, &self.direct_options).await?;
            bearer.apply(&mut req)?;
        }
        Ok(req)
    }

    // Downloads retain their existing transport even when uploads require a
    // journal adapter unavailable on this platform. Positive-Hub POSTs here
    // are upload controls; standalone query-missing does not set Hub mode.
    #[cfg(any(not(unix), test))]
    pub(super) async fn guard_unsupported_hub_upload(
        &self,
        mut req: TransferRequest,
    ) -> Result<TransferRequest> {
        if self.is_hub()
            && matches!(
                req.method,
                aos_transfer::Method::Put
                    | aos_transfer::Method::Post
                    | aos_transfer::Method::Delete
            )
        {
            let token = self
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, value)| aos_core::net::extract_bearer_token(value))
                .map(str::to_owned)
                .or_else(|| match self.engine.auth().get(&self.origin) {
                    Some(aos_transfer::Credential::Bearer { ref token, .. }) => Some(token.clone()),
                    _ => None,
                })
                .ok_or_else(|| {
                    anyhow::anyhow!("Hub upload policy needs an authenticated bearer")
                })?;
            let hub = aos_hub_client::HubClient::connect_with_token(&self.origin, &token)?;
            aos_hub_client::DirectHubControl::new(&hub)?
                .require_legacy_transport()
                .await?;
            // The request sends the same owned bearer used for policy proof,
            // without a later shared-cache substitution.
            req.headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
            req.headers
                .push(("Authorization".into(), format!("Bearer {token}")));
        }
        Ok(req)
    }

    /// Returns whether the caller supplied an explicit `Authorization` header.
    pub(super) fn has_explicit_authorization_header(&self) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    }

    /// Returns whether `url` points at the Hub's authenticated object-upload proxy.
    pub(super) fn is_hub_proxy_url(&self, url: &str) -> bool {
        url.starts_with(&format!(
            "{}/aos.hub.v1.BinaryCacheService/UploadObject/",
            self.origin
        ))
    }

    // `base_url` already encodes the view (e.g. `http://host:15000/default`);
    // callers MUST NOT append the view a second time.
    pub(super) fn narinfo_url(&self, store_hash: &str) -> String {
        format!("{}/{}.narinfo", self.base_url, store_hash)
    }

    pub(super) fn cache_info_url(&self) -> String {
        format!("{}/nix-cache-info", self.base_url)
    }

    pub(super) fn nar_url(&self, url: &str) -> String {
        format!("{}/{}", self.base_url, url)
    }

    pub(super) fn static_file_url(&self, relative_path: &str) -> String {
        format!(
            "{}/{}",
            self.base_url,
            relative_path.trim_start_matches('/')
        )
    }
}
