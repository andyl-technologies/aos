//! Native control transports for direct provider uploads.
//!
//! Standalone Native accepts authenticated public upload controls and owns the
//! storage operations and verification. Hybrid accepts private signed controls
//! from the paired Worker, which executes storage work. Both transports check
//! current users and target permissions before committing publication metadata.

pub mod authority;
pub(crate) mod native;
mod native_provider;
mod native_state;
mod native_targets;
pub mod reap_hook;
pub mod reconcile;

use aos_hub_service::direct_upload::{DirectInlineKeys, DirectUploadService};
use std::sync::Arc;

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::hybrid_ingress::HybridIngressAssertion;
use aos_hub_db::hybrid_ingress::HybridOriginRequest;
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_model::auth::jwt::JwtKeys;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse as _, Response};

/// Configured runtime factory using the router's actual current RPC authority.
pub trait DirectUploadTransportFactory: Send + Sync {
    /// Builds dispatch using the same IAM, leases and storage dependencies as RPC.
    ///
    /// # Errors
    /// Returns an error when independently configured dependencies are incomplete.
    fn build(
        &self,
        db: Arc<crate::db::Database>,
        rpc: Arc<aos_hub_service::service::RpcService>,
        jwt_keys: JwtKeys,
        deployment: &str,
    ) -> Result<Arc<DirectUploadTransport>>;
}

/// Authenticated metadata transport with exact deployment and executor pins.
pub struct DirectUploadTransport {
    service: DirectUploadService,
    jwt_keys: JwtKeys,
    logical_key: StorageWorkKey,
    deployment_id: String,
    executor_origin: String,
    clock_uncertainty_seconds: u64,
    /// Physical guard key that authenticates inline receipts; inline phases
    /// are refused while it is unset.
    inline_guard_key: Option<StorageWorkKey>,
}

impl DirectUploadTransport {
    /// Configures logical dispatch beside an explicitly paired Worker origin.
    ///
    /// The uncertainty must come from the independently reviewed deployment
    /// clock qualification. The authority separately requires qualified provider
    /// and current guard dependencies before accepting an original admission.
    ///
    /// # Errors
    /// Returns an error for invalid deployment, origin or uncertainty bounds.
    pub fn new(
        service: DirectUploadService,
        jwt_keys: JwtKeys,
        logical_key: StorageWorkKey,
        deployment_id: String,
        executor_origin: String,
        clock_uncertainty_seconds: u64,
    ) -> Result<Self> {
        let origin = url::Url::parse(&executor_origin)?;
        ensure!(
            valid_direct_identity(&deployment_id)
                && origin.scheme() == "https"
                && origin.host_str().is_some()
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none()
                && origin.origin().ascii_serialization() == executor_origin
                && (1..30).contains(&clock_uncertainty_seconds),
            "invalid direct logical transport configuration"
        );
        Ok(Self {
            service,
            jwt_keys,
            logical_key,
            deployment_id,
            executor_origin,
            clock_uncertainty_seconds,
            inline_guard_key: None,
        })
    }

    /// Enables inline Visibility pointer phases with the physical guard key.
    ///
    /// # Errors
    /// Returns an error when the guard key equals the storage-work key: guard
    /// receipts and Native permissions must never share authentication.
    pub fn with_inline_guard_key(mut self, guard_key: StorageWorkKey) -> Result<Self> {
        // Keys hold no comparable bytes; equal keys sign a probe equally.
        const PROBE: &[u8] = b"aos.direct-upload.inline-key-probe.v1";
        ensure!(
            guard_key.sign_body(PROBE)? != self.logical_key.sign_body(PROBE)?,
            "inline guard key must differ from the storage-work key"
        );
        self.inline_guard_key = Some(guard_key);
        Ok(self)
    }

    /// Handles the exact signed logical service body after verified hybrid ingress.
    ///
    /// No public object bytes are accepted by this handler. Bodies are bounded
    /// again at this boundary before signature verification or JSON decoding.
    pub async fn handle(&self, request: axum::extract::Request) -> Response {
        match self.handle_checked(request).await {
            Ok(response) => response,
            Err(status) => status.into_response(),
        }
    }

    async fn handle_checked(
        &self,
        request: axum::extract::Request,
    ) -> Result<Response, StatusCode> {
        if request.method() != Method::POST
            || request.uri().query().is_some()
            || request.extensions().get::<HybridOriginRequest>().is_none()
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let ingress = request
            .extensions()
            .get::<HybridIngressAssertion>()
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let authorization = single_header(request.headers(), header::AUTHORIZATION.as_str())?;
        let bearer =
            aos_core::net::extract_bearer_token(&authorization).ok_or(StatusCode::UNAUTHORIZED)?;
        let claims = self
            .jwt_keys
            .verify(bearer)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let path = request.uri().path().to_owned();
        let now = aos_hub_model::clock::now_unix_secs();
        let latest = u64::try_from(now)
            .ok()
            .and_then(|now| now.checked_add(self.clock_uncertainty_seconds))
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if path == "/aos.hub.v1.DirectUploadService/GetCapabilities" {
            if ingress.upload_phase.is_some() {
                return Err(StatusCode::BAD_REQUEST);
            }
            let body = axum::body::to_bytes(request.into_body(), 4096)
                .await
                .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
            let query: DirectGetCapabilities =
                decode_direct_control(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            let capabilities = self
                .service
                .get_capabilities(
                    &claims,
                    &query.target,
                    &self.deployment_id,
                    i64::try_from(latest).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                )
                .await
                .map_err(|error| {
                    tracing::warn!(error = ?error, "direct upload capability discovery failed");
                    StatusCode::SERVICE_UNAVAILABLE
                })?;
            let encoded = encode_direct_control(&capabilities)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let evidence = aos_hub_db::application_body_observation::produced_evidence(
                &encoded,
                "direct_capabilities",
                include_bytes!("mod.rs"),
                "exact_target_and_current_direct_profile",
            )
            .map(|mut evidence| {
                evidence.request = Some(aos_hub_db::application_body_observation::image(&body));
                evidence
            });
            let mut response = (StatusCode::OK, encoded).into_response();
            if let Some(evidence) = evidence {
                response.extensions_mut().insert(evidence);
            }
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Ok(response);
        }
        let phase = ingress
            .upload_phase
            .as_deref()
            .ok_or(StatusCode::BAD_REQUEST)?;
        let signature = single_header(request.headers(), DIRECT_LOGICAL_SIGNATURE_HEADER)?;
        let current = i64::try_from(latest).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if matches!(phase, "inline-authorize" | "inline-commit") {
            return self
                .handle_inline(request, &claims, &ingress, &path, phase, &signature, latest)
                .await;
        }

        let body = axum::body::to_bytes(request.into_body(), MAX_DIRECT_CONTROL_BYTES)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let envelope = verify_direct_logical_request(
            &self.logical_key,
            &signature,
            &body,
            &self.deployment_id,
            &self.executor_origin,
            latest,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        envelope
            .validate_transport("POST", &path, &ingress.authority, phase)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let reply = self
            .service
            .dispatch(&claims, &envelope, current)
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let signed = sign_direct_logical_reply(
            &self.logical_key,
            &DirectLogicalReplyEnvelope {
                context: envelope.context,
                reply,
            },
        )
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        signed_response(signed, Some(&body))
    }

    /// Handles one signed inline Visibility pointer phase.
    ///
    /// Inline envelopes carry whole batches of permissions or receipts, so
    /// their body bound is the 4 MiB inline control bound instead of the
    /// ordinary control bound. Authentication otherwise matches the logical
    /// phases: the storage-work signature, exact audience and the transport
    /// phase bound to the signed request arm all precede any SQL read.
    #[allow(clippy::too_many_arguments)]
    async fn handle_inline(
        &self,
        request: axum::extract::Request,
        claims: &aos_hub_model::auth::jwt::Claims,
        ingress: &HybridIngressAssertion,
        path: &str,
        phase: &str,
        signature: &str,
        latest: u64,
    ) -> Result<Response, StatusCode> {
        let guard_key = self
            .inline_guard_key
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let body = axum::body::to_bytes(request.into_body(), MAX_DIRECT_INLINE_CONTROL_BYTES)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let envelope = verify_direct_inline_request(
            &self.logical_key,
            signature,
            &body,
            &self.deployment_id,
            &self.executor_origin,
            latest,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
        envelope
            .validate_transport("POST", path, &ingress.authority, phase)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;

        let keys = DirectInlineKeys {
            storage: &self.logical_key,
            guard: guard_key,
        };
        let current = i64::try_from(latest).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let reply = self
            .service
            .dispatch_inline(claims, &envelope, keys, current)
            .await
            .map_err(|error| {
                tracing::warn!(error = ?error, "direct inline phase refused");
                StatusCode::UNAUTHORIZED
            })?;
        let signed = sign_direct_inline_reply(
            &self.logical_key,
            &DirectInlineReplyEnvelope {
                context: envelope.context,
                reply,
            },
        )
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        // Inline phases have no SQL projection checkpoint, so they produce no
        // body observation evidence.
        signed_response(signed, None)
    }
}

/// Builds the signed, uncached reply of one private control phase.
///
/// `observed` carries the request of a logical phase whose reply is recorded
/// as body observation evidence.
fn signed_response(
    signed: SignedDirectControl,
    observed: Option<&[u8]>,
) -> Result<Response, StatusCode> {
    let evidence = observed.and_then(|request| {
        aos_hub_db::application_body_observation::produced_evidence(
            &signed.body,
            "direct_logical_validated",
            include_bytes!("mod.rs"),
            "actual_checked_logical_context_original_phase_and_current_sql",
        )
        .map(|mut evidence| {
            evidence.request = Some(aos_hub_db::application_body_observation::image(request));
            evidence
        })
    });
    let mut response = (StatusCode::OK, signed.body).into_response();
    if let Some(evidence) = evidence {
        response.extensions_mut().insert(evidence);
    }
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        DIRECT_LOGICAL_SIGNATURE_HEADER,
        HeaderValue::from_str(&signed.signature).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
    );
    Ok(response)
}

fn single_header(headers: &HeaderMap, name: &str) -> Result<String, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(value
        .to_str()
        .map_err(|_| StatusCode::UNAUTHORIZED)?
        .to_owned())
}
