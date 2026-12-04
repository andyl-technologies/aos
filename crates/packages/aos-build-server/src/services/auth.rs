//! ConnectRPC implementation of `AuthService`.
//!
//! Exposes a single `GetToken` RPC — the ConnectRPC twin of the REST
//! `POST /oauth2/token` endpoint — that exchanges a long-lived
//! provisioning secret for a short-lived JWT access token.

use std::sync::Arc;

use connectrpc::{Encodable, RequestContext, Response, ServiceRequest, ServiceResult};

use aos_build_api::aos::auth::v1::*;

use crate::ops;
use crate::routes::AppState;

/// ConnectRPC auth service backed by the shared [`AppState`].
pub struct AuthServiceImpl {
    /// Shared server state (token store, JWT secret, config).
    pub state: Arc<AppState>,
}

impl AuthService for AuthServiceImpl {
    /// `GetToken` — exchanges a provisioning secret for a JWT.
    ///
    /// The secret travels in the request body (unlike the REST endpoint,
    /// which uses the `Authorization` header). Fails `unauthenticated` for
    /// an unknown/revoked/expired secret and `internal` on token-store or
    /// JWT-encoding errors. The response mirrors the OAuth2 token shape:
    /// access token, `Bearer` type, TTL, and space-joined scope.
    async fn get_token<'a>(
        &'a self,
        _ctx: RequestContext,
        req: ServiceRequest<'_, TokenRequest>,
    ) -> ServiceResult<impl Encodable<TokenResponse> + Send + use<'a>> {
        let issued = ops::exchange_provisioning_token(&self.state, req.provisioning_token)
            .map_err(ops::OpsError::into_connect_error)?;

        Response::ok(TokenResponse {
            access_token: issued.access_token,
            token_type: issued.token_type.into(),
            expires_in: issued.expires_in,
            scope: issued.scope,
            ..Default::default()
        })
    }
}
