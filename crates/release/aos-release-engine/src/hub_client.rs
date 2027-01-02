//! Authenticated Hub client resolution for pinned release destinations.

use anyhow::Result;
use aos_hub_client::HubClient;

/// Resolves a bearer token from an explicit value, `AOS_HUB_TOKEN`, or `AOS_TOKEN`.
fn resolve_hub_token(explicit: Option<&str>) -> Option<String> {
    let primary = std::env::var("AOS_HUB_TOKEN").ok();
    let fallback = std::env::var("AOS_TOKEN").ok();
    explicit
        .filter(|value| !value.is_empty())
        .or_else(|| primary.as_deref().filter(|value| !value.is_empty()))
        .or_else(|| fallback.as_deref().filter(|value| !value.is_empty()))
        .map(str::to_owned)
}

/// Resolves authenticated renewable credentials for a pinned release destination origin.
///
/// # Errors
///
/// Returns an error when no explicit token or matching Hub profile is
/// available, or when credential refresh or client configuration fails.
pub(crate) async fn release_hub_client(origin: &str, token: Option<&str>) -> Result<HubClient> {
    let resolved = resolve_hub_token(token);
    aos_registry_client::hub_auth::authenticated_hub_client(origin, resolved.as_deref()).await
}

/// Resolves a read client for a pinned release destination origin, attaching
/// explicit or renewable profile credentials when available and falling back
/// to anonymous access for public registries when no credential is configured.
///
/// # Errors
///
/// Returns an error when credential refresh fails or the origin/client
/// configuration is invalid.
pub(crate) async fn release_hub_read_client(
    origin: &str,
    token: Option<&str>,
) -> Result<HubClient> {
    let resolved = resolve_hub_token(token);
    aos_registry_client::hub_auth::hub_client(Some(origin), resolved.as_deref()).await
}

/// Resolves a fresh bearer token for a pinned release destination origin.
///
/// # Errors
///
/// Returns an error when credential refresh or Hub profile resolution fails.
pub(crate) async fn release_hub_token(origin: &str, token: Option<&str>) -> Result<Option<String>> {
    let resolved = resolve_hub_token(token);
    aos_registry_client::hub_auth::prepare_hub_access(Some(origin), resolved.as_deref()).await?;
    let (_, access_token) =
        aos_registry_client::hub_auth::resolve_access(Some(origin), resolved.as_deref())?;
    Ok(access_token)
}
