//! Unified credential and Hub client resolution shared across `aos` subcommands.
//!
//! All token-bearing commands (`hub`, `image`, `container`, `doc`, `release`,
//! `build`, `gc`, `cache`) resolve environment fallbacks and stored Hub
//! profiles through this module so precedence stays identical everywhere:
//!
//! 1. Explicit CLI flag (`--token`) or domain-specific env var bound by clap
//!    (for example `AOS_HUB_TOKEN`, `AOS_BUILD_TOKEN`, or `AOS_CACHE_TOKEN`).
//! 2. Optional domain-specific environment variable when not already bound by
//!    clap (`primary_env`).
//! 3. Legacy `AOS_TOKEN` fallback.
//! 4. Stored Hub profile credentials (for Hub API clients).

use anyhow::Result;
use aos_hub_client::HubClient;

pub use aos_registry_client::hub_auth::{
    install_device_grant, list_profiles, logout, prepare_hub_access, prepare_registry_profile,
    remove_profile, resolve_access, resolve_registry_access, show_profile, use_profile,
};

/// Resolves a bearer token from an explicit value, an optional primary
/// environment variable, and the legacy `AOS_TOKEN` fallback.
///
/// Empty strings are treated as unset at every layer.
pub(crate) fn resolve_env_token(
    explicit: Option<&str>,
    primary_env: Option<&str>,
) -> Option<String> {
    let primary_value = primary_env.and_then(|name| std::env::var(name).ok());
    let fallback_value = std::env::var("AOS_TOKEN").ok();
    resolve_token_precedence(
        explicit,
        primary_value.as_deref(),
        fallback_value.as_deref(),
    )
}

/// Pure precedence helper used by [`resolve_env_token`] and unit tests.
pub(crate) fn resolve_token_precedence(
    explicit: Option<&str>,
    primary: Option<&str>,
    legacy_fallback: Option<&str>,
) -> Option<String> {
    explicit
        .filter(|value| !value.is_empty())
        .or_else(|| primary.filter(|value| !value.is_empty()))
        .or_else(|| legacy_fallback.filter(|value| !value.is_empty()))
        .map(str::to_owned)
}

/// Resolves a Hub access token (`explicit` -> `AOS_HUB_TOKEN` -> `AOS_TOKEN`).
pub(crate) fn resolve_hub_token(explicit: Option<&str>) -> Option<String> {
    resolve_env_token(explicit, Some("AOS_HUB_TOKEN"))
}

/// Resolves a remote build/GC token (`explicit` -> `AOS_BUILD_TOKEN` -> `AOS_TOKEN`).
pub(crate) fn resolve_build_token(explicit: Option<&str>) -> Option<String> {
    resolve_env_token(explicit, Some("AOS_BUILD_TOKEN"))
}

/// Resolves a binary cache token (`explicit` -> `AOS_CACHE_TOKEN` -> `AOS_TOKEN`).
pub(crate) fn resolve_cache_token(explicit: Option<&str>) -> Option<String> {
    resolve_env_token(explicit, Some("AOS_CACHE_TOKEN"))
}

/// Resolves the active Hub profile and constructs a [`HubClient`].
///
/// Precedence is explicit `--token`, `AOS_HUB_TOKEN`, `AOS_TOKEN`, then the
/// matching stored Hub profile.
///
/// # Errors
///
/// Returns an error if the Hub origin cannot be resolved or client
/// construction fails.
pub(crate) async fn resolve_hub_client(
    hub: Option<&str>,
    token: Option<&str>,
) -> Result<HubClient> {
    let resolved = resolve_hub_token(token);
    aos_registry_client::hub_auth::hub_client(hub, resolved.as_deref()).await
}

/// Resolves authenticated renewable credentials for a pinned release
/// destination origin.
///
/// # Errors
///
/// Returns an error when no explicit token or matching profile is available,
/// or when credential refresh or client configuration fails.
pub(crate) async fn resolve_authenticated_hub_client(
    origin: &str,
    token: Option<&str>,
) -> Result<HubClient> {
    let resolved = resolve_hub_token(token);
    aos_registry_client::hub_auth::authenticated_hub_client(origin, resolved.as_deref()).await
}

#[cfg(test)]
mod tests {
    use super::resolve_token_precedence;

    #[test]
    fn precedence_prefers_explicit_then_primary_then_legacy() {
        assert_eq!(
            resolve_token_precedence(Some("cli"), Some("primary"), Some("legacy")),
            Some("cli".to_string())
        );
        assert_eq!(
            resolve_token_precedence(Some(""), Some("primary"), Some("legacy")),
            Some("primary".to_string())
        );
        assert_eq!(
            resolve_token_precedence(None, Some(""), Some("legacy")),
            Some("legacy".to_string())
        );
        assert_eq!(resolve_token_precedence(None, None, Some("")), None);
    }
}
