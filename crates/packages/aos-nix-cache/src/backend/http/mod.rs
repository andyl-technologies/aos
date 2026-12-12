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

mod aos_server;
#[cfg(unix)]
mod direct;
mod generic;
mod hub;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::sync::Semaphore;

use aos_transfer::{TransferEngine, TransferRequest};

use super::{
    AuthOptions, CacheBackend, HubUploadCache, ObjectUploadAdmission, StaticFileIdentity,
    TransferOptions, UploadedNarinfo,
};

/// Active HTTP protocol mode negotiated for an [`HttpBackend`].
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

#[async_trait]
impl HubUploadCache for HttpBackend {
    #[cfg(unix)]
    async fn direct_coordinator(
        &self,
        jobs: usize,
        bytes_per_second: u64,
    ) -> Result<Option<Arc<aos_hub_client::DirectUploadCoordinator>>> {
        self.discover_direct(jobs, bytes_per_second).await
    }

    #[cfg(unix)]
    async fn finish_direct_uploads(&self) -> Result<()> {
        if let Some(Some(coordinator)) = self.direct.get() {
            coordinator
                .finish(std::time::Duration::from_secs(3600))
                .await?;
            eprintln!("Direct upload client: {}", coordinator.diagnostic_summary());
        }
        Ok(())
    }

    async fn create_object_upload(&self, path: &str, size: u64) -> Result<Option<String>> {
        if !self.has_auth {
            return Ok(None);
        }
        let url = hub::create_object_upload(&self.transport, path, size).await?;
        self.promote_to_hub();
        Ok(url)
    }

    async fn upload_to_admitted_url(&self, url: &str, data: &[u8]) -> Result<()> {
        hub::upload_to_admitted_url(&self.transport, url, data).await
    }

    async fn create_object_uploads(
        &self,
        uploads: &[(String, u64)],
    ) -> Result<HashMap<String, ObjectUploadAdmission>> {
        if uploads.is_empty() || !self.has_auth {
            return Ok(HashMap::new());
        }
        let admitted = hub::create_object_uploads(&self.transport, uploads).await?;
        self.promote_to_hub();
        Ok(admitted)
    }

    async fn register_narinfos(&self, narinfos: &[UploadedNarinfo]) -> Result<()> {
        if narinfos.is_empty() {
            return Ok(());
        }
        match self.current_mode() {
            HttpMode::AosServer => Ok(()),
            HttpMode::Hub { .. } => hub::register_narinfos(&self.transport, narinfos).await,
            HttpMode::Generic => {
                for narinfo in narinfos {
                    generic::put_narinfo(&self.transport, &narinfo.store_hash, &narinfo.narinfo)
                        .await?;
                }
                Ok(())
            }
        }
    }

    fn supports_multipart(&self) -> bool {
        matches!(self.current_mode(), HttpMode::Hub { multipart_v1: true })
    }

    fn multipart_resume_namespace(&self) -> Option<String> {
        matches!(self.current_mode(), HttpMode::Hub { .. }).then(|| self.transport.base_url.clone())
    }

    async fn initiate_multipart(
        &self,
        nar_path: &str,
        size: u64,
        sha256: Option<&str>,
    ) -> Result<(String, u64)> {
        hub::initiate_multipart(&self.transport, nar_path, size, sha256).await
    }

    async fn upload_part(
        &self,
        nar_path: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<(u32, String)> {
        hub::upload_part(
            &self.transport,
            &self.multipart_part_permits,
            nar_path,
            upload_id,
            part_number,
            data,
        )
        .await
    }

    async fn complete_multipart(
        &self,
        nar_path: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<()> {
        hub::complete_multipart(&self.transport, nar_path, upload_id, parts).await
    }

    async fn abort_multipart(&self, nar_path: &str, upload_id: &str) -> Result<()> {
        hub::abort_multipart(&self.transport, nar_path, upload_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::AuthOptions;
    use aos_transfer::TransferEngineConfig;

    async fn make_backend(base_url: &str) -> HttpBackend {
        let engine = Arc::new(TransferEngine::new(TransferEngineConfig::default()));
        let auth = AuthOptions {
            view: "default".to_string(),
            ..Default::default()
        };
        HttpBackend::new(base_url, &auth, engine).await.unwrap()
    }

    #[tokio::test]
    async fn static_file_identity_treats_only_not_found_as_absent() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        for status in [404, 401] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let origin = format!("http://{}", listener.local_addr()?);
            let server = tokio::spawn(async move {
                let (mut connection, _) = listener.accept().await?;
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let count = connection.read(&mut buffer).await?;
                    anyhow::ensure!(count > 0 && request.len() < 8192, "invalid test request");
                    request.extend_from_slice(&buffer[..count]);
                }
                assert!(request.starts_with(b"GET /objects/pack/test.pack HTTP/1.1\r\n"));
                let reason = if status == 404 {
                    "Not Found"
                } else {
                    "Unauthorized"
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                connection.write_all(response.as_bytes()).await?;
                Ok::<_, anyhow::Error>(())
            });
            let backend = make_backend(&origin).await;

            let identity = backend.static_file_identity("objects/pack/test.pack").await;

            if status == 404 {
                assert!(identity?.is_none());
            } else {
                let error = identity.unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
                        .map(|error| error.status),
                    Some(401)
                );
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), server).await???;
        }
        Ok(())
    }

    #[tokio::test]
    async fn multipart_requests_classify_only_not_found_as_expired() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        for complete in [false, true] {
            for status in [404, 401] {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let origin = format!("http://{}", listener.local_addr()?);
                let server = tokio::spawn(async move {
                    let (mut connection, _) = listener.accept().await?;
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 1024];
                    let head_end = loop {
                        let count = connection.read(&mut buffer).await?;
                        anyhow::ensure!(count > 0 && request.len() < 8192, "invalid test request");
                        request.extend_from_slice(&buffer[..count]);
                        if let Some(index) =
                            request.windows(4).position(|bytes| bytes == b"\r\n\r\n")
                        {
                            break index + 4;
                        }
                    };
                    let head = std::str::from_utf8(&request[..head_end])?.to_ascii_lowercase();
                    let content_length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map(|length| length.trim().parse::<usize>())
                        .transpose()?
                        .unwrap_or(0);
                    while request.len() < head_end + content_length {
                        let count = connection.read(&mut buffer).await?;
                        anyhow::ensure!(count > 0, "test upload body ended early");
                        request.extend_from_slice(&buffer[..count]);
                    }
                    let expected = if complete {
                        "post /aos.hub.v1.binarycacheservice/completecachemultipartupload "
                    } else {
                        "put /aos.hub.v1.binarycacheservice/uploadpart/expired/1 "
                    };
                    assert!(head.starts_with(expected));
                    let reason = if status == 404 {
                        "Not Found"
                    } else {
                        "Unauthorized"
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    connection.write_all(response.as_bytes()).await?;
                    Ok::<_, anyhow::Error>(())
                });
                let mut config = TransferEngineConfig::default();
                config.retry.max_attempts = 1;
                let engine = Arc::new(TransferEngine::new(config));
                let backend = HttpBackend::new(&origin, &AuthOptions::default(), engine).await?;

                let result = if complete {
                    backend
                        .complete_multipart("nar/exact", "expired", &[(1, "etag".into())])
                        .await
                } else {
                    backend
                        .upload_part("nar/exact", "expired", 1, b"x")
                        .await
                        .map(|_| ())
                };

                let error = result.unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<super::super::MultipartSessionExpired>()
                        .is_some(),
                    status == 404
                );
                if status == 401 {
                    assert!(format!("{error:#}").contains("HTTP 401"));
                }
                tokio::time::timeout(std::time::Duration::from_secs(5), server).await???;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn origin_strips_view_path() {
        let backend = make_backend("http://127.0.0.1:15000/default").await;
        assert_eq!(backend.transport.origin, "http://127.0.0.1:15000");
    }

    #[tokio::test]
    async fn narinfo_url_does_not_double_view() {
        let backend = make_backend("http://127.0.0.1:15000/default").await;
        assert_eq!(
            backend.transport.narinfo_url("abc"),
            "http://127.0.0.1:15000/default/abc.narinfo"
        );
    }

    #[tokio::test]
    async fn nar_url_does_not_double_view() {
        let backend = make_backend("http://127.0.0.1:15000/default").await;
        assert_eq!(
            backend.transport.nar_url("nar/x.nar.zst"),
            "http://127.0.0.1:15000/default/nar/x.nar.zst"
        );
    }

    #[test]
    fn connect_json_requests_carry_protocol_version() {
        let mut request = TransferRequest::post("https://hub.example/rpc", Vec::new());
        hub::add_connect_json_headers(&mut request);

        assert!(request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type") && value == "application/json"
        }));
        assert!(request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("connect-protocol-version") && value == "1"
        }));
    }

    #[test]
    fn connect_json_encodes_u64_values_as_decimal_strings() {
        let size = u64::MAX;
        let single = serde_json::json!({ "size": hub::connect_json_u64(size) });
        let batch = serde_json::json!({ "sizes": [hub::connect_json_u64(size)] });

        assert_eq!(single["size"], size.to_string());
        assert_eq!(batch["sizes"][0], size.to_string());
    }

    #[test]
    fn multipart_admission_decodes_proto_json_u64_strings() {
        let response: aos_hub_api::BeginCacheMultipartUploadResponse =
            serde_json::from_value(serde_json::json!({
                "uploadId": "upload-one",
                "partSize": "8388608",
                "partUploadUrl": "https://hub.example/upload/one",
            }))
            .unwrap();

        assert_eq!(response.part_size, 8 * 1024 * 1024);
    }
}
