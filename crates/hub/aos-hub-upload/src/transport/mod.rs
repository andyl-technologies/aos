//! Same-origin sign-in and typed Connect-JSON requests to the Hub.
//!
//! The session cookie never becomes application state. The engine exchanges it,
//! together with the page's session-bound CSRF proof, for a five-minute bearer
//! that stays in WebAssembly memory. Every request then uses one generated
//! Connect path and a ProtoJSON request and reply.
//!
//! - [`error`] names what can go wrong at this boundary.
//! - [`fetch`] performs the requests with bounded replies.

mod error;
mod fetch;

pub(crate) use error::{Fault, TransportError};
pub(crate) use fetch::direct_browser_now;

use fetch::{
    CacheUploadRoute, ProviderFetchAbort, browser_origin, current_browser_route,
    exchange_browser_session, parsed_bytes_error_detail, send_bounded_connect, send_connect,
    send_direct_connect, send_file, validate_cache_upload_url, validate_publication_upload_url,
};

use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// One authenticated, memory-only browser API client.
#[derive(Clone)]
pub(crate) struct ApiClient {
    csrf: String,
    session: Arc<Mutex<aos_hub_api::BrowserSessionTokenResponse>>,
    direct_actor_proof: Arc<Mutex<Option<crate::direct::model::DirectActorProof>>>,
    direct_capabilities: Option<aos_hub_api::direct_upload::DirectUploadCapabilities>,
    upload_policy: Arc<Mutex<Option<crate::direct::model::InitialUploadPolicy>>>,
    require_legacy_upload_policy: bool,
    fault: Arc<Mutex<Option<Fault>>>,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("csrf", &"[REDACTED]")
            .field("session", &"[REDACTED]")
            .field("direct_actor_proof", &"[REDACTED]")
            .field("upload_policy", &"[REDACTED]")
            .field(
                "require_legacy_upload_policy",
                &self.require_legacy_upload_policy,
            )
            .finish()
    }
}

impl ApiClient {
    /// Clones the client for one transfer, which then reports its own fault.
    pub(crate) fn for_transfer(&self) -> Self {
        let mut client = self.clone();
        client.fault = Arc::new(Mutex::new(None));
        client
    }

    /// Returns why this client last failed, when that decides what to do next.
    ///
    /// Transfer code deliberately replaces provider detail with fixed text. The
    /// page still has to tell "sign in again" and "wait for the connection"
    /// apart from a refusal, so that much is kept beside the message.
    pub(crate) fn fault(&self) -> Option<Fault> {
        *self.fault_guard()
    }

    fn fault_guard(&self) -> MutexGuard<'_, Option<Fault>> {
        self.fault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn observe<T>(&self, reply: Result<T, TransportError>) -> Result<T, TransportError> {
        match reply {
            Ok(value) => {
                *self.fault_guard() = None;
                Ok(value)
            }
            Err(
                error @ (TransportError::Unreachable
                | TransportError::ControlUnknown
                | TransportError::DirectPartUnknown),
            ) => Err(self.unreachable(error)),
            Err(error) => Err(error),
        }
    }

    fn unreachable(&self, error: TransportError) -> TransportError {
        *self.fault_guard() = Some(Fault::Unreachable);
        error
    }

    fn session_expired(&self) -> TransportError {
        *self.fault_guard() = Some(Fault::SignedOut);
        TransportError::SessionExpired
    }

    /// Pins this upload run's reviewed authority independently of shared tokens.
    pub(crate) fn with_direct_upload_capabilities(
        mut self,
        capabilities: aos_hub_api::direct_upload::DirectUploadCapabilities,
    ) -> Self {
        self.direct_capabilities = Some(capabilities);
        self
    }

    /// Chooses upload discovery from one positive authenticated WhoAmI policy.
    ///
    /// `None` means explicit legacy or the successful older-server compatibility
    /// response, requiring no direct service or configured actor IDs. Required
    /// direct mode reconciles capabilities using the same bearer snapshot.
    ///
    /// # Errors
    /// Rejects unknown/unready policy, identity/discovery mismatch or transport
    /// refusal. Only one actual WhoAmI401 permits legitimate session refresh.
    pub(crate) async fn discover_upload(
        &self,
        target: &aos_hub_api::direct_upload::DirectCapabilitiesTarget,
    ) -> Result<Option<aos_hub_api::direct_upload::DirectUploadCapabilities>, TransportError> {
        use aos_hub_api::direct_upload::{
            DirectGetCapabilities, decode_direct_control, encode_direct_control,
        };
        let mut bearer = self.session_guard().access_token.clone();
        let mut policy = self.upload_policy_for(&bearer).await?;
        if policy.is_none() {
            let refreshed = self.refresh_browser_session().await?;
            bearer = refreshed.access_token.clone();
            *self.session_guard() = refreshed;
            policy = self.upload_policy_for(&bearer).await?;
        }
        let Some(policy) = policy else {
            return Err(self.session_expired());
        };
        if policy.is_legacy() {
            return Ok(None);
        }
        let body = encode_direct_control(&DirectGetCapabilities {
            target: target.clone(),
        })
        .map_err(|_| TransportError::InvalidPath)?;
        let send = policy
            .dispatch_with(
                &bearer,
                &browser_origin()?,
                direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
                false,
                |proven| {
                    send_direct_connect(
                        aos_hub_api::DIRECT_UPLOAD_SERVICE_GET_CAPABILITIES_PATH,
                        proven,
                        &body,
                    )
                },
            )
            .map_err(|_| TransportError::SessionExpired)?;
        let (status, response, _retry_after) = self.observe(send.await)?;
        if status != 200 {
            return Err(TransportError::DirectUpload(
                "Required upload discovery is unavailable; no file bytes were sent",
            ));
        }
        let capabilities = decode_direct_control(&response).map_err(|_| {
            TransportError::DirectUpload("The Hub returned invalid upload discovery")
        })?;
        policy
            .validate_discovery(
                &capabilities,
                target,
                direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
            )
            .map_err(|_| TransportError::SessionExpired)?;
        Ok(Some(capabilities))
    }

    /// Resolves the authenticated upload actor before a publication ID exists.
    ///
    /// # Errors
    /// Refuses unknown policy or failed authentication without selecting legacy.
    pub(crate) async fn publication_actor(
        &self,
    ) -> Result<Option<(String, String)>, TransportError> {
        let mut bearer = self.session_guard().access_token.clone();
        let mut policy = self.upload_policy_for(&bearer).await?;
        if policy.is_none() {
            let session = self.refresh_browser_session().await?;
            bearer = session.access_token.clone();
            *self.session_guard() = session;
            policy = self.upload_policy_for(&bearer).await?;
        }
        let Some(policy) = policy else {
            return Err(self.session_expired());
        };
        Ok(policy
            .actor()
            .map(|(deployment, principal)| (deployment.into(), principal.into())))
    }

    /// Sends bounded metadata admission under the original authenticated actor.
    ///
    /// Publication capabilities cannot exist before Seal. Each request instead
    /// re-proves WhoAmI policy with the exact bearer dispatched to Native.
    ///
    /// # Errors
    /// Refuses another actor/mode/path, unknown replies or excessive metadata.
    pub(crate) async fn call_publication<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        request: &Q,
        actor: &(String, String),
    ) -> Result<R, TransportError> {
        let body = aos_hub_api::direct_upload::encode_direct_control(request).map_err(|_| {
            TransportError::DirectUpload("The publication control exceeds its byte limit")
        })?;
        let reply = self.call_publication_raw(path, body, actor).await?;
        serde_json::from_slice(&reply)
            .map_err(|_| TransportError::DirectUpload("The publication reply is invalid"))
    }

    async fn call_publication_raw(
        &self,
        path: &str,
        body: Vec<u8>,
        actor: &(String, String),
    ) -> Result<Vec<u8>, TransportError> {
        use aos_hub_api::*;
        let large_reply = matches!(
            path,
            PUBLISH_SERVICE_SEAL_REGISTRY_PUBLICATION_MANIFEST_PATH
                | PUBLISH_SERVICE_GET_REGISTRY_PUBLICATION_PATH
        );
        if !matches!(
            path,
            REGISTRY_SERVICE_GET_REGISTRY_PATH
                | PUBLISH_SERVICE_LIST_REGISTRY_PUBLICATIONS_PATH
                | PUBLISH_SERVICE_BEGIN_REGISTRY_PUBLICATION_MANIFEST_PATH
                | PUBLISH_SERVICE_APPEND_REGISTRY_PUBLICATION_MANIFEST_PATH
                | PUBLISH_SERVICE_SEAL_REGISTRY_PUBLICATION_MANIFEST_PATH
                | PUBLISH_SERVICE_GET_REGISTRY_PUBLICATION_PATH
        ) {
            return Err(TransportError::InvalidPath);
        }
        let limit = if large_reply {
            aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES
        } else {
            aos_hub_api::direct_upload::MAX_DIRECT_CONTROL_BYTES
        };
        for attempt in 0..2 {
            let bearer = self.session_guard().access_token.clone();
            if let Some(policy) = self.upload_policy_for(&bearer).await? {
                if policy.actor() != Some((actor.0.as_str(), actor.1.as_str())) {
                    return Err(TransportError::DirectUpload(
                        "The publication actor or policy changed",
                    ));
                }
                let send = policy
                    .dispatch_with(
                        &bearer,
                        &browser_origin()?,
                        direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
                        false,
                        |proven| send_bounded_connect(path, proven, &body, limit),
                    )
                    .map_err(|_| TransportError::SessionExpired)?;
                let (status, reply, retry_after) = self.observe(send.await)?;
                if status == 200 {
                    return Ok(reply);
                }
                if status != 401 {
                    let detail = parsed_bytes_error_detail(
                        &reply,
                        retry_after.as_deref(),
                        "Publication admission was refused; original progress was preserved",
                    );
                    return Err(TransportError::Http { status, detail });
                }
                *self
                    .upload_policy
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            }
            if attempt == 1 {
                return Err(self.session_expired());
            }
            let session = self.refresh_browser_session().await?;
            *self.session_guard() = session;
        }
        Err(self.session_expired())
    }

    /// Marks only this clone's old upload path for exact-bearer policy checks.
    pub(crate) fn for_legacy_upload(&self) -> Self {
        let mut client = self.clone();
        client.require_legacy_upload_policy = true;
        client
    }

    async fn upload_policy_for(
        &self,
        bearer: &str,
    ) -> Result<Option<crate::direct::model::InitialUploadPolicy>, TransportError> {
        let origin = browser_origin()?;
        let now = direct_browser_now().map_err(|_| TransportError::SessionExpired)?;
        let cached = self
            .upload_policy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(policy) = cached.filter(|policy| policy.matches(bearer, &origin, now)) {
            return Ok(Some(policy));
        }
        let (status, response, _retry_after) = self.observe(
            send_direct_connect(aos_hub_api::IDENTITY_SERVICE_WHO_AM_I_PATH, bearer, b"{}").await,
        )?;
        if status == 401 {
            return Ok(None);
        }
        if status != 200 {
            return Err(TransportError::DirectUpload(
                "Authenticated upload policy is unavailable; no file bytes were sent",
            ));
        }
        let identity: aos_hub_api::WhoAmIResponse =
            aos_hub_api::direct_upload::decode_direct_control(&response).map_err(|_| {
                TransportError::DirectUpload("The Hub returned invalid upload policy")
            })?;
        let policy = crate::direct::model::InitialUploadPolicy::from_authenticated(
            bearer,
            &origin,
            &identity,
            direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
        )
        .map_err(|_| TransportError::SessionExpired)?;
        *self
            .upload_policy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(policy.clone());
        Ok(Some(policy))
    }

    async fn legacy_upload_snapshot(
        &self,
        allow_refresh: bool,
    ) -> Result<
        (
            String,
            Option<crate::direct::model::InitialUploadPolicy>,
            bool,
        ),
        TransportError,
    > {
        let mut bearer = self.session_guard().access_token.clone();
        if !self.require_legacy_upload_policy {
            return Ok((bearer, None, false));
        }
        let mut policy = self.upload_policy_for(&bearer).await?;
        let refreshed = policy.is_none();
        if refreshed {
            if !allow_refresh {
                return Err(self.session_expired());
            }
            // The bounded policy readback itself observed an actual 401. Refresh
            // before sending any body, sharing the existing one-refresh budget.
            let session = self.refresh_browser_session().await?;
            bearer = session.access_token.clone();
            *self.session_guard() = session;
            policy = self.upload_policy_for(&bearer).await?;
        }
        let Some(policy) = policy else {
            return Err(self.session_expired());
        };
        if !policy.is_legacy() {
            return Err(TransportError::DirectUpload(
                "Current actor requires direct upload; legacy bytes were not sent",
            ));
        }
        Ok((bearer, Some(policy), refreshed))
    }

    fn dispatch_legacy_with<'a, T>(
        &self,
        policy: Option<&crate::direct::model::InitialUploadPolicy>,
        bearer: &'a str,
        send: impl FnOnce(&'a str) -> T,
    ) -> Result<T, TransportError> {
        match policy {
            Some(policy) => policy
                .dispatch_with(
                    bearer,
                    &browser_origin()?,
                    direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
                    true,
                    send,
                )
                .map_err(|_| TransportError::SessionExpired),
            None if !self.require_legacy_upload_policy => Ok(send(bearer)),
            None => Err(TransportError::SessionExpired),
        }
    }

    /// Invokes a closed, byte-bounded direct upload control without raw error data.
    ///
    /// # Errors
    /// Returns an error for an invalid method, oversized control, failed session
    /// refresh, non-success status or malformed bounded response.
    pub(crate) async fn call_direct<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        request: &Q,
    ) -> Result<R, TransportError> {
        self.call_direct_bound(path, request, None).await
    }

    /// Preserves the authenticated actor when refreshing a direct control request.
    ///
    /// # Errors
    /// Returns an error if refresh changes actor/owner, discovery expires or any
    /// bounded request or response is invalid.
    pub(crate) async fn call_direct_for_actor<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        request: &Q,
        deployment: &str,
        principal: &str,
        target: &aos_hub_api::direct_upload::DirectCapabilitiesTarget,
    ) -> Result<R, TransportError> {
        self.call_direct_bound(path, request, Some((deployment, principal, target)))
            .await
    }

    async fn call_direct_bound<Q: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        request: &Q,
        actor: Option<(
            &str,
            &str,
            &aos_hub_api::direct_upload::DirectCapabilitiesTarget,
        )>,
    ) -> Result<R, TransportError> {
        use aos_hub_api::direct_upload::{decode_direct_control, encode_direct_control};
        let body = encode_direct_control(request).map_err(|_| {
            TransportError::DirectUpload("The upload control exceeds its byte limit")
        })?;
        let response = self.call_direct_raw(path, body, actor).await?;
        decode_direct_control(&response).map_err(|_| {
            TransportError::DirectUpload("The Hub returned invalid direct upload metadata")
        })
    }

    async fn call_direct_raw(
        &self,
        path: &str,
        body: Vec<u8>,
        actor: Option<(
            &str,
            &str,
            &aos_hub_api::direct_upload::DirectCapabilitiesTarget,
        )>,
    ) -> Result<Vec<u8>, TransportError> {
        if !aos_hub_api::EXPECTED_CONNECT_PATHS.contains(&path)
            || !path.starts_with("/aos.hub.v1.DirectUploadService/")
        {
            return Err(TransportError::InvalidPath);
        }
        // Snapshot ONCE. Other ApiClient clones may refresh their shared session
        // during proof I/O; they cannot change the bearer used by this request.
        let mut bearer = self.session_guard().access_token.clone();
        let mut result = self
            .send_direct_as_actor(path, &bearer, &body, actor)
            .await?;
        if result.is_none() || result.as_ref().is_some_and(|(status, _, _)| *status == 401) {
            let refreshed = self.refresh_browser_session().await?;
            bearer = refreshed.access_token.clone();
            *self.session_guard() = refreshed;
            // Even an unchanged JWT must reprove the policy after an actual 401.
            *self
                .direct_actor_proof
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            result = self
                .send_direct_as_actor(path, &bearer, &body, actor)
                .await?;
        }
        let Some((status, response, retry_after)) = result else {
            return Err(self.session_expired());
        };
        if status == 401 {
            return Err(self.session_expired());
        }
        if !(200..300).contains(&status) {
            let detail = parsed_bytes_error_detail(
                &response,
                retry_after.as_deref(),
                "Direct upload control was refused; original progress was preserved",
            );
            return Err(TransportError::Http { status, detail });
        }
        Ok(response)
    }

    async fn send_direct_as_actor(
        &self,
        path: &str,
        bearer: &str,
        body: &[u8],
        actor: Option<(
            &str,
            &str,
            &aos_hub_api::direct_upload::DirectCapabilitiesTarget,
        )>,
    ) -> Result<Option<(u16, Vec<u8>, Option<String>)>, TransportError> {
        let Some((deployment, principal, target)) = actor else {
            // Unscoped calls are discovery only, never a mutation escape hatch.
            if path != aos_hub_api::DIRECT_UPLOAD_SERVICE_GET_CAPABILITIES_PATH {
                return Err(TransportError::InvalidPath);
            }
            return self
                .observe(send_direct_connect(path, bearer, body).await)
                .map(Some);
        };
        let Some(proof) = self
            .actor_proof_for(bearer, deployment, principal, target)
            .await?
        else {
            // Only an actual 401 may invoke the single legitimate refresh budget.
            return Ok(None);
        };
        if let Some(original) = &self.direct_capabilities {
            proof.validate_capabilities(original).map_err(|_| {
                TransportError::DirectUpload(
                    "The original direct upload policy changed during renewal",
                )
            })?;
        }
        let send = proof
            .dispatch_with(
                bearer,
                deployment,
                principal,
                target,
                direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
                |proven| send_direct_connect(path, proven, body),
            )
            .map_err(|_| TransportError::SessionExpired)?;
        self.observe(send.await).map(Some)
    }

    async fn actor_proof_for(
        &self,
        bearer: &str,
        deployment: &str,
        principal: &str,
        target: &aos_hub_api::direct_upload::DirectCapabilitiesTarget,
    ) -> Result<Option<crate::direct::model::DirectActorProof>, TransportError> {
        use aos_hub_api::direct_upload::{
            DirectGetCapabilities, DirectUploadCapabilities, decode_direct_control,
            encode_direct_control,
        };
        let now = direct_browser_now().map_err(|_| TransportError::SessionExpired)?;
        let cached = self
            .direct_actor_proof
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(proof) =
            cached.filter(|proof| proof.matches(bearer, deployment, principal, target, now))
        {
            return Ok(Some(proof));
        }
        let discovery = encode_direct_control(&DirectGetCapabilities {
            target: target.clone(),
        })
        .map_err(|_| TransportError::InvalidPath)?;
        let (code, bytes, _retry_after) = self.observe(
            send_direct_connect(
                aos_hub_api::DIRECT_UPLOAD_SERVICE_GET_CAPABILITIES_PATH,
                bearer,
                &discovery,
            )
            .await,
        )?;
        if code == 401 {
            return Ok(None);
        }
        if code != 200 {
            return Err(TransportError::SessionExpired);
        }
        let capabilities: DirectUploadCapabilities =
            decode_direct_control(&bytes).map_err(|_| TransportError::SessionExpired)?;
        let proof = crate::direct::model::DirectActorProof::from_authenticated(
            bearer,
            deployment,
            principal,
            target,
            &capabilities,
            direct_browser_now().map_err(|_| TransportError::SessionExpired)?,
        )
        .map_err(|_| TransportError::SessionExpired)?;
        *self
            .direct_actor_proof
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(proof.clone());
        Ok(Some(proof))
    }

    /// Sends exact delegated bytes without inheriting application credentials.
    ///
    /// The browser supplies Content-Length from the bounded Blob; JavaScript
    /// cannot set that forbidden header. Actual provider acceptance and CORS
    /// exposure of ETag remain deployment qualification requirements.
    ///
    /// # Errors
    /// Returns an error for changed origin/placement/length, unsupported headers,
    /// redirect or transport failure, refusal, or a missing/invalid exposed ETag.
    pub(crate) async fn put_direct_part(
        &self,
        grant: &aos_hub_api::direct_upload::DirectPartGrant,
        profile: &aos_hub_api::direct_upload::DirectProviderProfile,
        body: &web_sys::Blob,
        retained: &crate::direct::model::PartDispatchContext,
    ) -> Result<String, TransportError> {
        use aos_hub_api::direct_upload::valid_direct_etag;
        use wasm_bindgen::JsCast as _;
        use wasm_bindgen_futures::JsFuture;
        profile.validate_placement(&grant.placement).map_err(|_| {
            TransportError::DirectUpload("The provider grant changed the original destination")
        })?;
        let url = web_sys::Url::new(&grant.url)
            .map_err(|_| TransportError::DirectUpload("The provider grant URL is invalid"))?;
        if url.protocol() != "https:"
            || url.origin() != profile.provider_origin
            || body.size() != grant.part.byte_size.get() as f64
        {
            return Err(TransportError::DirectUpload(
                "The provider grant changed its origin or byte length",
            ));
        }
        let abort = ProviderFetchAbort::new()?;
        let init = web_sys::RequestInit::new();
        init.set_signal(Some(&abort.0.signal()));
        init.set_method("PUT");
        init.set_body(body.as_ref());
        init.set_credentials(web_sys::RequestCredentials::Omit);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_mode(web_sys::RequestMode::Cors);
        let request = web_sys::Request::new_with_str_and_init(&grant.url, &init).map_err(|_| {
            TransportError::DirectUpload(
                "The browser could not construct the delegated part request",
            )
        })?;
        for header in &grant.required_headers {
            match header.name.as_str() {
                "content-length" if header.value == grant.part.byte_size.get().to_string() => {}
                "x-amz-content-sha256" => request
                    .headers()
                    .set(&header.name, &header.value)
                    .map_err(|_| {
                        TransportError::DirectUpload(
                            "The browser could not set the delegated checksum",
                        )
                    })?,
                _ => {
                    return Err(TransportError::DirectUpload(
                        "The provider grant contains unsupported browser headers",
                    ));
                }
            }
        }
        let window = web_sys::window().ok_or(TransportError::DirectUpload(
            "The browser fetch runtime is unavailable",
        ))?;
        // Source rehash and the concurrency queue have already awaited. This
        // exact retained-tuple and current-clock gate is adjacent to Fetch with
        // no await between the final scalar observation and actual dispatch.
        let fetch = retained
            .dispatch_with(grant, direct_browser_now, || {
                window.fetch_with_request(&request)
            })
            .map_err(|_| {
                TransportError::DirectUpload(
                    "The original provider grant is invalid or expired before dispatch",
                )
            })?;
        let response = JsFuture::from(fetch)
            .await
            .map_err(|_| self.unreachable(TransportError::DirectPartUnknown))?
            .dyn_into::<web_sys::Response>()
            .map_err(|_| TransportError::DirectUpload("The provider reply was invalid"))?;
        if !(200..300).contains(&response.status()) {
            return Err(TransportError::Http {
                status: response.status(),
                detail: "The delegated provider upload was refused".into(),
            });
        }
        let etag = response
            .headers()
            .get("etag")
            .map_err(|_| TransportError::DirectUpload("The provider ETag could not be read"))?
            .ok_or(TransportError::DirectUpload(
                "The provider omitted a CORS-readable ETag; resume preserves the original part",
            ))?;
        if !valid_direct_etag(&etag) {
            return Err(TransportError::DirectUpload(
                "The provider returned an invalid part ETag",
            ));
        }
        Ok(etag)
    }

    /// Exchanges the ambient browser session for one short-lived API bearer.
    ///
    /// # Errors
    ///
    /// Returns an error when the CSRF proof is absent, the exchange request
    /// fails, the Hub rejects the session, or the response is malformed.
    pub(crate) async fn from_browser_session(csrf: &str) -> Result<Self, TransportError> {
        if csrf.is_empty() {
            return Err(TransportError::MissingCsrf);
        }
        let session = exchange_browser_session(csrf, &current_browser_route()).await?;
        Ok(Self {
            csrf: csrf.to_string(),
            session: Arc::new(Mutex::new(session)),
            direct_actor_proof: Arc::new(Mutex::new(None)),
            direct_capabilities: None,
            upload_policy: Arc::new(Mutex::new(None)),
            require_legacy_upload_policy: false,
            fault: Arc::new(Mutex::new(None)),
        })
    }

    /// Invokes one generated Connect-JSON unary method.
    ///
    /// `path` must be one of the generated `*_PATH` constants in
    /// [`aos_hub_api`].
    ///
    /// # Errors
    ///
    /// Returns an error when request serialization or transport fails, the Hub
    /// returns a non-success status, or the response violates its message type.
    pub(crate) async fn call<RequestMessage, ResponseMessage>(
        &self,
        path: &str,
        request: &RequestMessage,
    ) -> Result<ResponseMessage, TransportError>
    where
        RequestMessage: Serialize,
        ResponseMessage: DeserializeOwned,
    {
        let request_body = serde_json::to_string(request)
            .map_err(|error| TransportError::Json(error.to_string()))?;
        let response_body = self.call_raw(path, request_body).await?;
        serde_json::from_str(&response_body)
            .map_err(|error| TransportError::Json(error.to_string()))
    }

    async fn call_raw(&self, path: &str, request_body: String) -> Result<String, TransportError> {
        if !aos_hub_api::EXPECTED_CONNECT_PATHS.contains(&path) {
            return Err(TransportError::InvalidPath);
        }
        let (bearer, policy, refreshed) = self.legacy_upload_snapshot(true).await?;
        let send = self.dispatch_legacy_with(policy.as_ref(), &bearer, |proven| {
            send_connect(path, proven, &request_body)
        })?;
        let (mut status, mut response_body, mut retry_after) = self.observe(send.await)?;
        if status == 401 && !refreshed {
            let refreshed = self.refresh_browser_session().await?;
            *self.session_guard() = refreshed;
            let (bearer, policy, _) = self.legacy_upload_snapshot(false).await?;
            let send = self.dispatch_legacy_with(policy.as_ref(), &bearer, |proven| {
                send_connect(path, proven, &request_body)
            })?;
            (status, response_body, retry_after) = self.observe(send.await)?;
        }
        if status == 401 {
            return Err(self.session_expired());
        }
        if !(200..300).contains(&status) {
            return Err(TransportError::Http {
                status,
                detail: crate::hub_reply::parse_connect_error_detail(
                    &response_body,
                    retry_after.as_deref(),
                ),
            });
        }
        Ok(response_body)
    }

    /// Uploads exact publication bytes to a server-issued same-origin URL.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL escapes the typed publication route, the
    /// request fails, or the Hub rejects the bytes.
    pub(crate) async fn put_publication_object(
        &self,
        upload_url: &str,
        file: &web_sys::File,
        sent: &Rc<dyn Fn(u64)>,
    ) -> Result<(), TransportError> {
        validate_publication_upload_url(upload_url)?;
        let client = self.for_legacy_upload();
        let (bearer, policy, refreshed) = client.legacy_upload_snapshot(true).await?;
        let send = client.dispatch_legacy_with(policy.as_ref(), &bearer, |proven| {
            send_file(upload_url, Some(proven), file, sent)
        })?;
        let (mut status, mut response_body, mut retry_after) = self.observe(send.await)?;
        if status == 401 && !refreshed {
            let session = self.refresh_browser_session().await?;
            *client.session_guard() = session;
            let (bearer, policy, _) = client.legacy_upload_snapshot(false).await?;
            let send = client.dispatch_legacy_with(policy.as_ref(), &bearer, |proven| {
                send_file(upload_url, Some(proven), file, sent)
            })?;
            (status, response_body, retry_after) = self.observe(send.await)?;
        }
        if status == 401 {
            return Err(self.session_expired());
        }
        if !(200..300).contains(&status) {
            let detail = if response_body.trim().is_empty() {
                "publication upload was rejected".to_string()
            } else {
                crate::hub_reply::parse_connect_error_detail(&response_body, retry_after.as_deref())
            };
            return Err(TransportError::Http { status, detail });
        }
        Ok(())
    }

    /// Uploads cache-object bytes to a server-issued direct or Hub-proxy URL.
    ///
    /// A bearer is attached only to typed same-origin proxy URLs. Direct-origin
    /// capabilities retain their query signature and never receive Hub
    /// credentials.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is not an HTTP(S) upload capability, the
    /// request fails, or the upload endpoint rejects the bytes.
    pub(crate) async fn put_cache_object(
        &self,
        upload_url: &str,
        body: &web_sys::Blob,
        sent: &Rc<dyn Fn(u64)>,
    ) -> Result<Option<aos_hub_api::CacheMultipartPart>, TransportError> {
        let CacheUploadRoute {
            same_origin,
            expects_part,
        } = validate_cache_upload_url(upload_url)?;
        let (bearer, policy, refreshed) = self.legacy_upload_snapshot(true).await?;
        let send = self.dispatch_legacy_with(policy.as_ref(), &bearer, |proven| {
            send_file(upload_url, same_origin.then_some(proven), body, sent)
        })?;
        let (mut status, mut response, mut retry_after) = self.observe(send.await)?;
        if same_origin && status == 401 && !refreshed {
            let refreshed = self.refresh_browser_session().await?;
            *self.session_guard() = refreshed;
            let (bearer, policy, _) = self.legacy_upload_snapshot(false).await?;
            let send = self.dispatch_legacy_with(policy.as_ref(), &bearer, |proven| {
                send_file(upload_url, Some(proven), body, sent)
            })?;
            (status, response, retry_after) = self.observe(send.await)?;
        }
        if same_origin && status == 401 {
            return Err(self.session_expired());
        }
        if !(200..300).contains(&status) {
            return Err(TransportError::Http {
                status,
                detail: crate::hub_reply::parse_connect_error_detail(
                    &response,
                    retry_after.as_deref(),
                ),
            });
        }
        if !expects_part {
            return Ok(None);
        }
        if response.trim().is_empty() {
            return Err(TransportError::Json(
                "multipart upload omitted its part receipt".to_string(),
            ));
        }
        serde_json::from_str(&response)
            .map(Some)
            .map_err(|error| TransportError::Json(error.to_string()))
    }

    async fn refresh_browser_session(
        &self,
    ) -> Result<aos_hub_api::BrowserSessionTokenResponse, TransportError> {
        let exchanged = exchange_browser_session(&self.csrf, &current_browser_route()).await;
        match self.observe(exchanged) {
            Ok(session) => Ok(session),
            Err(TransportError::SessionExpired | TransportError::Http { status: 401, .. }) => {
                Err(self.session_expired())
            }
            Err(error) => Err(error),
        }
    }

    fn session_guard(&self) -> MutexGuard<'_, aos_hub_api::BrowserSessionTokenResponse> {
        match self.session.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}
