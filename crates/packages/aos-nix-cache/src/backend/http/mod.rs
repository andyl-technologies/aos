//! HTTP(S) cache backend dispatching across generic, AOS server, and Hub protocols.
//!
//! One backend serves three explicit protocol modes:
//!
//! - [`generic`] — plain GET/PUT/HEAD on `<hash>.narinfo` and `nar/...` URLs,
//!   compatible with any Nix binary cache.
//! - [`aos_server`] — provisioning-token JWT exchange at `/oauth2/token`,
//!   batch `/query-missing`, `/upload-pack` for batched NAR import, and
//!   server-synthesised narinfo / cache-info.
//! - [`hub`] — Connect-JSON Hub control plane (`CreateCacheObjectUploads`,
//!   `RegisterCacheNarinfos`, and typed resumable multipart uploads).
//!
//! Shared transport state lives in [`transport`], and the [`HubUploadCache`]
//! implementation lives in [`hub_upload`].

mod aos_server;
#[cfg(unix)]
mod direct;
mod generic;
mod hub;
mod hub_upload;
mod transport;

use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::sync::Semaphore;

use aos_transfer::TransferEngine;

use super::{AuthOptions, CacheBackend, HubUploadCache, StaticFileIdentity, TransferOptions};

use transport::{HttpMode, HttpTransport};

/// HTTP(S) cache backend supporting generic Nix caches, AOS build servers, and
/// AOS Hub origins.
pub struct HttpBackend {
    transport: HttpTransport,
    /// Whether the backend authenticated via an AOS provisioning token.
    is_aos: bool,
    /// Whether the backend authenticated via provisioning token or carries an
    /// explicit `Authorization` header capable of Hub admission discovery.
    has_auth: bool,
    /// Aggregate in-flight multipart body budget for this Hub origin.
    multipart_part_permits: Semaphore,
    #[cfg(unix)]
    direct: tokio::sync::OnceCell<Option<Arc<aos_hub_client::DirectUploadCoordinator>>>,
}

impl HttpBackend {
    /// Creates a backend for `url`, authenticating against the AOS server or
    /// Hub when `auth.token` is set.
    ///
    /// Custom `Name: value` headers from `auth.headers` are parsed once and
    /// attached to every subsequent request.
    ///
    /// # Errors
    ///
    /// Returns an error if an AOS provisioning token is supplied but the JWT
    /// exchange at `/oauth2/token` fails.
    pub async fn new(url: &str, auth: &AuthOptions, engine: Arc<TransferEngine>) -> Result<Self> {
        let base_url = url.trim_end_matches('/').to_string();

        let origin = url::Url::parse(&base_url)
            .ok()
            .and_then(|u| {
                let scheme = u.scheme().to_string();
                let host = u.host_str()?.to_string();
                Some(match u.port() {
                    Some(p) => format!("{scheme}://{host}:{p}"),
                    None => format!("{scheme}://{host}"),
                })
            })
            .unwrap_or_else(|| base_url.clone());

        let mut headers = Vec::new();
        for h in &auth.headers {
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        let is_aos = auth.token.is_some();
        #[cfg(unix)]
        let mut direct_options = auth.direct_upload.clone();
        #[cfg(unix)]
        if let Some(secret) = &auth.token {
            direct_options.authentication = Some(Arc::new(
                aos_hub_client::DirectProvisioningAuthentication::new(&origin, secret.clone())?,
            ));
        }

        let transport = HttpTransport {
            engine,
            base_url,
            origin,
            headers,
            mode: RwLock::new(HttpMode::Generic),
            #[cfg(unix)]
            direct_options,
            #[cfg(unix)]
            legacy_direct_bearer: tokio::sync::OnceCell::new(),
            transfer: TransferOptions::default(),
        };

        if let Some(ref provisioning_token) = auth.token {
            let caps = aos_server::authenticate(&transport, provisioning_token).await?;
            let mode = if caps.is_hub {
                HttpMode::Hub {
                    multipart_v1: caps.multipart_v1,
                }
            } else {
                HttpMode::AosServer
            };
            transport.set_mode(mode);
        }

        let has_auth = is_aos || transport.has_explicit_authorization_header();

        Ok(Self {
            transport,
            is_aos,
            has_auth,
            multipart_part_permits: Semaphore::new(hub::HUB_MULTIPART_PART_CONCURRENCY),
            #[cfg(unix)]
            direct: tokio::sync::OnceCell::new(),
        })
    }

    /// Attaches transport and streaming tuning options to this backend.
    #[must_use]
    pub fn with_transfer_options(mut self, transfer: TransferOptions) -> Self {
        self.transport.transfer = transfer;
        self
    }

    fn current_mode(&self) -> HttpMode {
        self.transport.current_mode()
    }

    fn promote_to_hub(&self) {
        self.transport
            .set_mode(HttpMode::Hub { multipart_v1: true });
    }
}

#[async_trait]
impl CacheBackend for HttpBackend {
    async fn exists(&self, relative_path: &str) -> Result<bool> {
        generic::exists(&self.transport, relative_path).await
    }

    async fn static_file_identity(
        &self,
        relative_path: &str,
    ) -> Result<Option<StaticFileIdentity>> {
        generic::static_file_identity(&self.transport, relative_path).await
    }

    async fn put_static_file(
        &self,
        relative_path: &str,
        source: &Path,
        content_type: Option<&str>,
        cache_control: Option<&str>,
        content_disposition: Option<&str>,
        sha256: Option<&str>,
    ) -> Result<()> {
        #[cfg(unix)]
        if self
            .stage_direct_file(relative_path, source, sha256)
            .await?
        {
            return Ok(());
        }
        let size = tokio::fs::metadata(source)
            .await
            .with_context(|| format!("stat static file {}", source.display()))?
            .len();

        // A caller may provide a previously minted Authorization header rather
        // than a provisioning token. Typed admission discovers the Hub before
        // choosing between direct and multipart delivery.
        let discovered_admission = match self.current_mode() {
            HttpMode::Hub { .. } => None,
            HttpMode::Generic | HttpMode::AosServer
                if self.transport.has_explicit_authorization_header() =>
            {
                self.create_object_upload(relative_path, size).await?
            }
            HttpMode::Generic | HttpMode::AosServer => None,
        };

        if let HttpMode::Hub { multipart_v1 } = self.current_mode() {
            let admitted_url = match discovered_admission {
                Some(url) => Some(url),
                None => self.create_object_upload(relative_path, size).await?,
            };
            if let Some(url) = admitted_url {
                let upload = hub::AdmittedStaticFile {
                    relative_path,
                    admitted_url: &url,
                    source,
                    content_type,
                    cache_control,
                    content_disposition,
                    sha256,
                };
                return hub::put_admitted_static_file(&self.transport, &upload).await;
            }
            if !multipart_v1 {
                anyhow::bail!(
                    "AOS server did not negotiate multipart support for large static file {relative_path}"
                );
            }
            return crate::push::upload_multipart_source(
                self,
                relative_path,
                aos_transfer::MultipartSource::File(source.to_path_buf()),
                sha256,
            )
            .await;
        }

        generic::put_static_file(
            &self.transport,
            relative_path,
            source,
            content_type,
            cache_control,
            content_disposition,
            sha256,
        )
        .await
    }

    async fn has_narinfo(&self, store_hash: &str) -> Result<bool> {
        generic::has_narinfo(&self.transport, store_hash).await
    }

    async fn get_narinfo(&self, store_hash: &str) -> Result<String> {
        generic::get_narinfo(&self.transport, store_hash).await
    }

    async fn put_narinfo(&self, store_hash: &str, content: &str) -> Result<()> {
        #[cfg(unix)]
        if self
            .stage_direct_bytes(
                &format!("{store_hash}.narinfo"),
                content.as_bytes(),
                aos_hub_api::direct_upload::DirectDependencyPhase::Visibility,
            )
            .await?
        {
            return Ok(());
        }
        match self.current_mode() {
            HttpMode::Hub { .. } => {
                let path = format!("{store_hash}.narinfo");
                let upload_url = self
                    .create_object_upload(&path, content.len() as u64)
                    .await?
                    .context("Hub did not admit the narinfo upload")?;
                self.upload_to_admitted_url(&upload_url, content.as_bytes())
                    .await
            }
            HttpMode::AosServer => {
                // AOS servers synthesize narinfo on demand from the ValidPaths
                // DB once NARs/packs are imported.
                Ok(())
            }
            HttpMode::Generic => generic::put_narinfo(&self.transport, store_hash, content).await,
        }
    }

    async fn get_nar(&self, url: &str) -> Result<Vec<u8>> {
        generic::get_nar(&self.transport, url).await
    }

    async fn put_nar(&self, filename: &str, data: &[u8]) -> Result<()> {
        #[cfg(unix)]
        if self
            .stage_direct_bytes(
                &format!("nar/{filename}"),
                data,
                aos_hub_api::direct_upload::DirectDependencyPhase::Content,
            )
            .await?
        {
            return Ok(());
        }
        match self.current_mode() {
            HttpMode::Hub { multipart_v1 } => {
                let path = format!("nar/{filename}");
                match self.create_object_upload(&path, data.len() as u64).await? {
                    Some(upload_url) => self.upload_to_admitted_url(&upload_url, data).await,
                    None if multipart_v1 => {
                        crate::push::upload_nar_multipart(self, filename, data.to_vec()).await
                    }
                    None => anyhow::bail!("Hub requires unsupported multipart for this NAR upload"),
                }
            }
            HttpMode::AosServer | HttpMode::Generic => {
                generic::put_nar(&self.transport, filename, data).await
            }
        }
    }

    async fn query_missing(&self, store_hashes: &[&str]) -> Result<Vec<String>> {
        match self.current_mode() {
            HttpMode::AosServer => aos_server::query_missing(&self.transport, store_hashes).await,
            HttpMode::Generic | HttpMode::Hub { .. } => {
                generic::query_missing(&self.transport, store_hashes).await
            }
        }
    }

    async fn ensure_cache_info(&self, _store_dir: &str) -> Result<()> {
        #[cfg(unix)]
        if self
            .stage_direct_bytes(
                "nix-cache-info",
                b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 30\n",
                aos_hub_api::direct_upload::DirectDependencyPhase::Visibility,
            )
            .await?
        {
            return Ok(());
        }
        // HTTP caches are assumed to already serve nix-cache-info.
        Ok(())
    }

    async fn put_cache_info(&self, content: &str) -> Result<()> {
        #[cfg(unix)]
        if self
            .stage_direct_bytes(
                "nix-cache-info",
                content.as_bytes(),
                aos_hub_api::direct_upload::DirectDependencyPhase::Visibility,
            )
            .await?
        {
            return Ok(());
        }
        if self.is_aos {
            // AOS server cache-info is served dynamically from the view.
            return Ok(());
        }
        generic::put_cache_info(&self.transport, content).await
    }

    async fn upload_pack(&self, data: &[u8]) -> Result<Vec<String>> {
        aos_server::upload_pack(&self.transport, data).await
    }

    fn transfer_manager(&self) -> Option<&TransferEngine> {
        Some(self.transport.engine.as_ref())
    }

    fn transfer_options(&self) -> TransferOptions {
        self.transport.transfer.clone()
    }

    fn supports_pack(&self) -> bool {
        matches!(self.current_mode(), HttpMode::AosServer)
    }

    fn as_hub_upload(&self) -> Option<&dyn HubUploadCache> {
        match self.current_mode() {
            HttpMode::Hub { .. } => Some(self as &dyn HubUploadCache),
            HttpMode::Generic if self.has_auth => Some(self as &dyn HubUploadCache),
            HttpMode::Generic | HttpMode::AosServer => None,
        }
    }
}

#[cfg(test)]
mod tests;
