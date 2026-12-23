//! Bearer challenge authorization, scoped token caching, and deferred credential loading.

use anyhow::{Context, Result, bail, ensure};
use reqwest::StatusCode;
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::Zeroizing;

use super::http::{
    bearer_header, challenge_scope_is_subset, external_client, parse_bearer_challenge,
    read_bounded_body, same_authority, validate_bearer_realm,
};
use super::{RegistryClient, TOKEN_RESPONSE_LIMIT, token_request};

impl RegistryClient {
    pub(super) fn token_for_scope(&self, scope: &str) -> Result<Option<Zeroizing<String>>> {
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

    pub(super) fn store_scoped_token(&self, scope: &str, token: Zeroizing<String>) -> Result<()> {
        self.inner
            .scoped_tokens
            .lock()
            .map_err(|_| anyhow::anyhow!("OCI token cache lock is poisoned"))?
            .insert(scope.to_string(), token);
        Ok(())
    }

    pub(super) async fn deferred_credential(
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

    #[cfg(unix)]
    pub(super) async fn seed_or_deferred_token(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Zeroizing<String>>> {
        if let Some(seed) = &self.inner.seed_token {
            return Ok(Some(seed.clone()));
        }
        self.deferred_credential(cancellation).await
    }

    pub(super) async fn authorize(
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
