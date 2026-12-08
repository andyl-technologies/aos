//! Authenticated OCI Distribution client with resumable verified transfers.
//!
//! The client accepts a complete [`RegistryReference`], validates that an
//! explicit registry origin names the same authority, and implements the standard
//! Bearer challenge. Pull retains partial blobs and resumes with ranges. Push
//! persists only upload locations and offsets - never credentials - and updates
//! a mutable tag only after the entire descriptor graph is verified and durable.

#[cfg(unix)]
mod direct;
mod publication;
mod pull;
mod push;
mod token_request;

#[cfg(test)]
mod request_tests;

pub use push::verified_release_graph;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use futures_util::StreamExt as _;
use futures_util::future::BoxFuture;
use reqwest::header::{
    AUTHORIZATION, CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, WWW_AUTHENTICATE,
};
use reqwest::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::layout::VerifiedImage;
use crate::reference::{PlatformSelector, RegistryReference};
use aos_oci_types::{ContainerRelease, RepositoryName, Sha256Digest};

pub use publication::{
    VerifiedPublicationCommit, VerifiedPublicationHook, VerifiedPublicationRequest,
    VerifiedPublicationResult, VerifiedPublicationSession,
};

const TOKEN_RESPONSE_LIMIT: usize = 1024 * 1024;

/// One stable progress event emitted by a pull or push operation.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum TransferEvent {
    /// A descriptor is being checked locally or remotely.
    Checking {
        /// Exact SHA-256 digest.
        digest: String,
    },
    /// A blob download is progressing.
    Downloading {
        /// Exact SHA-256 digest.
        digest: String,
        /// Bytes now durably present in the partial file.
        offset: u64,
        /// Expected descriptor byte length.
        total: u64,
    },
    /// A blob upload is progressing.
    Uploading {
        /// Exact SHA-256 digest.
        digest: String,
        /// Bytes acknowledged by the registry.
        offset: u64,
        /// Expected descriptor byte length.
        total: u64,
    },
    /// One descriptor transfer or remote existence check completed.
    Complete {
        /// Exact SHA-256 digest.
        digest: String,
        /// Exact descriptor byte length.
        size: u64,
    },
}

/// Verified result of publishing one selected image graph.
#[derive(Clone, Debug, Serialize)]
pub struct PushResult {
    /// The selected image that was verified before the first network effect.
    pub image: VerifiedImage,
    /// Digest of the exact index bytes uploaded by digest and, for tags, assigned last.
    pub published_index_digest: Sha256Digest,
}

/// Pull behavior and durable destination state.
#[derive(Clone)]
pub struct PullOptions {
    /// Destination directory for the OCI layout and retained partial blobs.
    pub destination: PathBuf,
    /// Runnable platform to select from an index.
    pub platform: PlatformSelector,
    /// Cooperative cancellation observed between network and filesystem writes.
    pub cancellation: CancellationToken,
    /// Optional stable progress-event sink.
    pub events: Option<UnboundedSender<TransferEvent>>,
}

impl PullOptions {
    /// Creates pull options for the native host platform.
    #[must_use]
    pub fn native(destination: PathBuf) -> Self {
        Self {
            destination,
            platform: PlatformSelector::native(),
            cancellation: CancellationToken::new(),
            events: None,
        }
    }
}

/// Push behavior and credential-free resumable state.
#[derive(Clone)]
pub struct PushOptions {
    /// Source OCI layout directory.
    pub source: PathBuf,
    /// Runnable platform to select from the source index.
    pub platform: PlatformSelector,
    /// Private local directory holding upload location/offset checkpoints.
    pub state_directory: PathBuf,
    /// Maximum bytes sent in one PATCH request.
    pub chunk_bytes: usize,
    /// Cooperative cancellation observed between upload chunks and tag writes.
    pub cancellation: CancellationToken,
    /// Optional stable progress-event sink.
    pub events: Option<UnboundedSender<TransferEvent>>,
}

/// Result of uploading every object named by one signed AOS release graph.
#[derive(Clone, Debug, Serialize)]
pub struct ReleaseGraphPushResult {
    /// Exact immutable OCI index digest declared by the release sidecar.
    pub root_index_digest: Sha256Digest,
    /// Number of distinct content-addressed objects admitted by the graph walk.
    pub object_count: usize,
}

impl PushOptions {
    /// Creates push options using the native platform and 4 MiB chunks.
    #[must_use]
    pub fn native(source: PathBuf, state_directory: PathBuf) -> Self {
        Self {
            source,
            platform: PlatformSelector::native(),
            state_directory,
            chunk_bytes: 4 * 1024 * 1024,
            cancellation: CancellationToken::new(),
            events: None,
        }
    }
}

/// A native OCI Distribution client bound to one registry origin.
#[derive(Clone)]
pub struct RegistryClient {
    inner: Arc<ClientInner>,
    #[cfg(unix)]
    direct_options: aos_hub_client::DirectUploadOptions,
}

type CredentialProvider = Arc<dyn Fn() -> BoxFuture<'static, Result<Option<String>>> + Send + Sync>;

struct ClientInner {
    http: reqwest::Client,
    origin: Url,
    reference_authority: String,
    seed_token: Option<Zeroizing<String>>,
    credential_provider: Option<CredentialProvider>,
    deferred_token: tokio::sync::OnceCell<Option<Zeroizing<String>>>,
    scoped_tokens: Mutex<BTreeMap<String, Zeroizing<String>>>,
    #[cfg(unix)]
    direct_registry: Mutex<Option<String>>,
}

impl RegistryClient {
    /// Constructs a client for a reference and optional explicit registry origin.
    ///
    /// Without `origin`, HTTPS is used at the reference authority. An explicit
    /// HTTP origin is accepted only for a loopback host, supporting native Hub
    /// development without weakening remote credential transport.
    ///
    /// # Errors
    ///
    /// Returns an error when the origin is not root-mounted HTTP(S), names a
    /// different authority, uses non-loopback plaintext HTTP, or the HTTP client
    /// cannot be constructed.
    pub fn new(
        reference: &RegistryReference,
        origin: Option<&str>,
        seed_token: Option<String>,
    ) -> Result<Self> {
        Self::build(reference, origin, seed_token, None)
    }

    /// Constructs a client that loads credentials only after anonymous authentication fails.
    ///
    /// The provider is called only when a same-origin Bearer token endpoint
    /// rejects an anonymous request with 401 or 403, or the registry rejects
    /// the resulting anonymous scoped token. A successfully resolved credential
    /// is cached for this client and never sent to an external token realm.
    ///
    /// # Errors
    ///
    /// Returns the same construction errors as [`Self::new`]. Provider errors
    /// are propagated by the transfer that needs authentication.
    pub fn with_credential_provider<F, Fut>(
        reference: &RegistryReference,
        origin: Option<&str>,
        provider: F,
    ) -> Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<String>>> + Send + 'static,
    {
        Self::build(
            reference,
            origin,
            None,
            Some(Arc::new(move || Box::pin(provider()))),
        )
    }

    fn build(
        reference: &RegistryReference,
        origin: Option<&str>,
        seed_token: Option<String>,
        credential_provider: Option<CredentialProvider>,
    ) -> Result<Self> {
        let origin = match origin {
            Some(origin) => Url::parse(origin).context("parsing registry origin")?,
            None => reference.default_origin()?,
        };
        validate_origin(&origin, reference.authority())?;
        let http = build_http_client(None).context("building OCI HTTP client")?;
        Ok(Self {
            inner: Arc::new(ClientInner {
                http,
                origin,
                reference_authority: reference.authority().to_string(),
                seed_token: seed_token.map(Zeroizing::new),
                credential_provider,
                deferred_token: tokio::sync::OnceCell::new(),
                scoped_tokens: Mutex::new(BTreeMap::new()),
                #[cfg(unix)]
                direct_registry: Mutex::new(None),
            }),
            #[cfg(unix)]
            direct_options: aos_hub_client::DirectUploadOptions::default(),
        })
    }

    /// Pulls and verifies one selected platform into a resumable OCI layout.
    ///
    /// # Errors
    ///
    /// Returns an error for authentication or HTTP failure, cancellation,
    /// malformed registry content, any descriptor mismatch, unsafe local state,
    /// or final layout verification failure.
    pub async fn pull(
        &self,
        reference: &RegistryReference,
        options: &PullOptions,
    ) -> Result<VerifiedImage> {
        self.ensure_reference(reference)?;
        pull::run(self, reference, options).await
    }

    /// Verifies and pushes one selected platform, updating the tag last.
    ///
    /// # Errors
    ///
    /// Returns an error for local graph corruption, authentication or HTTP
    /// failure, invalid resumable state, upload digest disagreement,
    /// cancellation, or a final manifest/tag update failure.
    pub async fn push(
        &self,
        reference: &RegistryReference,
        options: &PushOptions,
    ) -> Result<PushResult> {
        self.ensure_reference(reference)?;
        push::run(self, reference, options).await
    }

    /// Pushes an image while attempting authorized cross-repository blob mounts.
    ///
    /// Each source is a repository in the same registry authority. The client
    /// obtains source-pull and destination-push grants together, checks that the
    /// source owns the blob, and falls back to a normal upload when mounting is
    /// unavailable.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::push`], plus authorization or protocol
    /// failures while checking and mounting source blobs.
    pub async fn push_with_mounts(
        &self,
        reference: &RegistryReference,
        options: &PushOptions,
        mount_sources: &[RepositoryName],
    ) -> Result<PushResult> {
        self.ensure_reference(reference)?;
        push::run_with_mounts(self, reference, options, mount_sources).await
    }

    /// Verifies and uploads the complete graph declared by a signed AOS release.
    ///
    /// The destination must use the release's immutable index digest. Every
    /// config, layer, platform manifest, index, and evidence payload is checked
    /// locally before the first request. Documents are then written by digest
    /// only; this operation never mutates a tag or marks a release verified.
    ///
    /// # Errors
    ///
    /// Returns an error when the sidecar and local layout disagree, the graph
    /// is incomplete or cyclic, a descriptor fails exact verification, the
    /// destination is not the declared digest, or a Distribution transfer fails.
    pub async fn push_release_graph(
        &self,
        reference: &RegistryReference,
        options: &PushOptions,
        release: &ContainerRelease,
        mount_sources: &[RepositoryName],
    ) -> Result<ReleaseGraphPushResult> {
        self.ensure_reference(reference)?;
        push::run_release_graph(self, reference, options, release, mount_sources).await
    }

    /// Deletes an immutable manifest or index digest.
    ///
    /// Tag deletion is deliberately rejected because it is ambiguous across
    /// registries and bypasses the Hub's tag compare-and-swap history.
    ///
    /// # Errors
    ///
    /// Returns an error for a tag reference, authentication or HTTP failure,
    /// cancellation, or a registry that refuses digest deletion.
    pub async fn delete_manifest(
        &self,
        reference: &RegistryReference,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        self.ensure_reference(reference)?;
        push::delete_manifest(self, reference, cancellation).await
    }

    /// Cancels all resumable upload sessions recorded for a repository.
    ///
    /// Checkpoints are removed only after the registry accepts deletion or
    /// reports the session absent. A bounded retry absorbs transient service
    /// unavailability while an in-flight upload request finishes. Credentials
    /// are never stored in the state directory.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe or foreign checkpoint state, cancellation,
    /// authentication failure, or a registry that refuses an upload deletion
    /// after the bounded retry window.
    pub async fn cancel_uploads(
        &self,
        reference: &RegistryReference,
        state_directory: &std::path::Path,
        cancellation: &CancellationToken,
    ) -> Result<usize> {
        self.ensure_reference(reference)?;
        push::cancel_uploads(self, reference, state_directory, cancellation).await
    }

    fn ensure_reference(&self, reference: &RegistryReference) -> Result<()> {
        ensure!(
            reference.authority() == self.inner.reference_authority,
            "registry client is bound to a different reference authority"
        );
        Ok(())
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.inner
            .origin
            .join(path)
            .context("constructing Distribution URL")
    }

    async fn send(
        &self,
        method: Method,
        url: Url,
        scope: &str,
        headers: &HeaderMap,
        body: Option<Bytes>,
        cancellation: &CancellationToken,
    ) -> Result<Response> {
        let scopes = [scope.to_string()];
        self.send_scoped(method, url, &scopes, headers, body, cancellation)
            .await
    }

    async fn send_scoped(
        &self,
        method: Method,
        url: Url,
        scopes: &[String],
        headers: &HeaderMap,
        body: Option<Bytes>,
        cancellation: &CancellationToken,
    ) -> Result<Response> {
        let scopes = normalized_scopes(scopes)?;
        let cache_key = scopes.join("\n");
        let mut retries = 0;
        let mut retried_closed_head = false;
        let mut previous_challenge = None;
        ensure_not_cancelled(cancellation)?;
        // A concurrent cache refresh must not change a transport replay's
        // Authorization. Only this request's explicit challenge replaces it.
        let mut token = self.token_for_scope(&cache_key)?;
        loop {
            ensure_not_cancelled(cancellation)?;
            let mut request = self
                .inner
                .http
                .request(method.clone(), url.clone())
                .headers(headers.clone());
            if let Some(token) = token.as_deref() {
                request = request.bearer_auth(token);
            }
            if let Some(body) = body.clone() {
                // Some registries require explicit framing for empty upload
                // requests even when the transport could infer their length.
                if body.is_empty() && !headers.contains_key(CONTENT_LENGTH) {
                    request = request.header(CONTENT_LENGTH, "0");
                }
                request = request.body(body);
            }
            let result = tokio::select! {
                biased;
                () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
                response = request.send() => response,
            };
            let response = match result {
                Ok(response) => response,
                Err(error)
                    if method == Method::HEAD
                        && body.as_ref().is_none_or(Bytes::is_empty)
                        && !retried_closed_head
                        && is_closed_connection_error(&error) =>
                {
                    // A bodyless HEAD has no provider effect to replay. Spend
                    // one transport retry across this entire logical request,
                    // independently of the existing authentication exchanges.
                    // Reqwest's existing safe protocol-NACK policy is retained.
                    retried_closed_head = true;
                    continue;
                }
                Err(error) => return Err(error).context("sending Distribution request"),
            };
            let denied = matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            );
            // An anonymous token can carry fewer grants than requested. Retry
            // only this denied request after one authenticated exchange.
            let retry_credentials = retries == 1 && self.inner.credential_provider.is_some();
            if !denied
                || retries >= 2
                || (retries == 1 && !retry_credentials)
                || (retries == 0 && response.status() != StatusCode::UNAUTHORIZED)
            {
                #[cfg(unix)]
                self.observe_direct_readiness(&response)?;
                return Ok(response);
            }
            let challenge = match response.headers().get(WWW_AUTHENTICATE) {
                Some(value) => value
                    .to_str()
                    .context("registry returned a non-ASCII authentication challenge")?
                    .to_owned(),
                None => previous_challenge
                    .clone()
                    .context("registry returned 401 without WWW-Authenticate")?,
            };
            let authorized_token = self
                .authorize(&challenge, &scopes, cancellation, retry_credentials)
                .await?;
            self.store_scoped_token(&cache_key, authorized_token.clone())?;
            token = Some(authorized_token);
            previous_challenge = Some(challenge);
            retries += 1;
        }
    }

    async fn get_blob(
        &self,
        url: Url,
        scope: &str,
        headers: &HeaderMap,
        cancellation: &CancellationToken,
    ) -> Result<Response> {
        const MAX_REDIRECTS: usize = 3;

        let mut current = url;
        let mut authenticated = true;
        for hop in 0..=MAX_REDIRECTS {
            let response = if authenticated {
                self.send(
                    Method::GET,
                    current.clone(),
                    scope,
                    headers,
                    None,
                    cancellation,
                )
                .await?
            } else {
                let client = external_client(&current, cancellation).await?;
                let request = client.get(current.clone()).headers(headers.clone());
                tokio::select! {
                    () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
                    response = request.send() => response.context("sending redirected blob request")?,
                }
            };
            if !response.status().is_redirection() {
                return Ok(response);
            }
            ensure!(
                matches!(
                    response.status(),
                    StatusCode::MOVED_PERMANENTLY
                        | StatusCode::FOUND
                        | StatusCode::TEMPORARY_REDIRECT
                        | StatusCode::PERMANENT_REDIRECT
                ),
                "registry returned an unsupported blob redirect status"
            );
            ensure!(hop < MAX_REDIRECTS, "registry blob redirect limit exceeded");
            let next = resolve_location(&current, &response)?;
            validate_blob_redirect(&self.inner.origin, &next)?;
            authenticated = same_authority(&next, &self.inner.origin);
            current = next;
        }
        bail!("registry blob redirect limit exceeded")
    }

    fn token_for_scope(&self, scope: &str) -> Result<Option<Zeroizing<String>>> {
        let scoped = self
            .inner
            .scoped_tokens
            .lock()
            .map_err(|_| anyhow::anyhow!("OCI token cache lock is poisoned"))?;
        Ok(scoped
            .get(scope)
            .cloned()
            .or_else(|| self.inner.seed_token.clone()))
    }

    fn store_scoped_token(&self, scope: &str, token: Zeroizing<String>) -> Result<()> {
        self.inner
            .scoped_tokens
            .lock()
            .map_err(|_| anyhow::anyhow!("OCI token cache lock is poisoned"))?
            .insert(scope.to_string(), token);
        Ok(())
    }

    async fn deferred_credential(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Zeroizing<String>>> {
        let Some(provider) = &self.inner.credential_provider else {
            return Ok(None);
        };
        let seed = tokio::select! {
            () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
            seed = self.inner.deferred_token.get_or_try_init(|| async {
                provider().await.map(|token| token.map(Zeroizing::new))
            }) => seed?,
        };
        Ok(seed.clone())
    }

    async fn authorize(
        &self,
        challenge: &str,
        requested_scopes: &[String],
        cancellation: &CancellationToken,
        require_credentials: bool,
    ) -> Result<Zeroizing<String>> {
        let parameters = parse_bearer_challenge(challenge)?;
        let realm = parameters
            .get("realm")
            .context("Bearer challenge lacks realm")?;
        let mut realm = Url::parse(realm).context("Bearer challenge realm is not a URL")?;
        ensure!(
            matches!(realm.scheme(), "http" | "https"),
            "Bearer challenge realm must use HTTP or HTTPS"
        );
        ensure!(
            realm.username().is_empty() && realm.password().is_none(),
            "Bearer realm must not contain credentials"
        );
        ensure!(
            realm.fragment().is_none(),
            "Bearer realm must not contain a fragment"
        );
        validate_bearer_realm(&self.inner.origin, &realm)?;
        if let Some(challenge_scope) = parameters.get("scope") {
            ensure!(
                requested_scopes
                    .iter()
                    .any(|scope| challenge_scope_is_subset(scope, challenge_scope)),
                "registry challenged for a different repository or additional action scope"
            );
        }
        {
            let mut query = realm.query_pairs_mut();
            if let Some(service) = parameters.get("service") {
                query.append_pair("service", service);
            }
            for scope in requested_scopes {
                query.append_pair("scope", scope);
            }
        }

        let same_origin = same_authority(&realm, &self.inner.origin);
        let external;
        let mut request = if same_origin {
            self.inner.http.get(realm.clone())
        } else {
            external = external_client(&realm, cancellation).await?;
            external.get(realm.clone())
        };
        let deferred_seed;
        if same_origin {
            let seed = if require_credentials {
                deferred_seed = self.deferred_credential(cancellation).await?;
                deferred_seed.as_deref()
            } else {
                self.inner.seed_token.as_deref()
            };
            if let Some(seed) = seed {
                request = request.header(AUTHORIZATION, bearer_header(seed)?);
            }
        }
        let mut response =
            token_request::send(request, cancellation, "requesting registry bearer token").await?;
        // Public registries can challenge every request and still issue tokens
        // anonymously. Consult local credentials only after that exchange fails.
        if same_origin
            && matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            )
            && !require_credentials
            && self.inner.credential_provider.is_some()
        {
            let seed = self.deferred_credential(cancellation).await?;
            if let Some(seed) = seed {
                let request = self
                    .inner
                    .http
                    .get(realm)
                    .header(AUTHORIZATION, bearer_header(&seed)?);
                response = token_request::send(
                    request,
                    cancellation,
                    "requesting authenticated registry bearer token",
                )
                .await?;
            }
        }
        ensure!(
            response.status().is_success(),
            "registry bearer-token request failed with {}",
            response.status()
        );
        let bytes = read_bounded_body(
            response,
            TOKEN_RESPONSE_LIMIT,
            cancellation,
            "registry bearer-token response",
        )
        .await?;

        #[derive(Deserialize)]
        struct TokenResponse {
            token: Option<String>,
            access_token: Option<String>,
        }
        let response: TokenResponse =
            serde_json::from_slice(&bytes).context("decoding registry bearer-token response")?;
        let token = response
            .token
            .or(response.access_token)
            .filter(|token| !token.is_empty())
            .context("registry bearer-token response lacks a token")?;
        Ok(Zeroizing::new(token))
    }
}

#[cfg(unix)]
impl RegistryClient {
    /// Sets explicit provider network policy and private direct retry custody.
    ///
    /// Direct mode is selected only by authenticated readiness/discovery, never
    /// by a registry URL shape. Unconfigured third-party Distribution is unchanged.
    #[must_use]
    pub fn with_direct_upload_options(
        mut self,
        options: aos_hub_client::DirectUploadOptions,
    ) -> Self {
        self.direct_options = options;
        self
    }
}

// Inspect typed causes only after excluding establishment, timeout, redirect,
// and body failures. Status responses and error messages never authorize retry.
fn is_closed_connection_error(error: &reqwest::Error) -> bool {
    if error.is_connect() || error.is_timeout() || error.is_redirect() || error.is_body() {
        return false;
    }
    has_closed_connection_cause(error)
}

fn has_closed_connection_cause(error: &reqwest::Error) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = cause {
        if let Some(error) = error.downcast_ref::<std::io::Error>()
            && matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            )
        {
            return true;
        }
        cause = error.source();
    }
    false
}

mod http;
#[cfg(test)]
mod tests;
use http::*;
