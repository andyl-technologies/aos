//! Native adapters from the hub's concrete types to the core service ports.
//!
//! The shared, transport-free service
//! ([`RpcService`](aos_hub_service::service::RpcService)) depends on a small
//! set of platform ports — a [`RateLimiter`](aos_hub_service::ratelimit::RateLimiter)
//! and a [`SurfaceProvider`](aos_hub_service::fetch::SurfaceProvider) — so the
//! same method bodies run unchanged on the native hub and the Cloudflare Worker.
//! The native hub already owns concrete equivalents (the in-process
//! [`RateLimiter`](crate::ratelimit::RateLimiter) and the filesystem/HTTP
//! [`SurfaceFetch`](crate::fetch::SurfaceFetch) transports), so this module is the
//! thin glue that makes those concrete types *satisfy the core ports*:
//!
//! - [`crate::ratelimit::RateLimiter`] gains an
//!   [`aos_hub_service::ratelimit::RateLimiter`] impl. The core trait method is
//!   `async`; the hub's check is a synchronous counter read-modify-write, so the
//!   impl simply runs it inline. The two enums ([`RateClass`] and
//!   [`RateDecision`]) are mirror-for-mirror and are mapped by name.
//! - [`crate::fetch::LocalFsFetch`] and [`crate::fetch::HttpFetch`] each gain an
//!   [`aos_hub_service::fetch::SurfaceFetch`] impl with the identical
//!   `fetch`/`describe` signatures, delegating to their inherent methods.
//! - [`HubSurfaceProvider`] is the
//!   [`SurfaceProvider`](aos_hub_service::fetch::SurfaceProvider): every topology
//!   read opens the selected placement's binding and prefix directly.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;

use aos_hub_model::secret_version::{
    ResolvedSecretVersion, SecretVersionResolver, validate_secret_version_ref,
};
use aos_hub_service::ratelimit as core_rl;

mod adapters;
mod fetch;
#[cfg(test)]
mod frozen_tests;
mod http_reindex;
mod s3;
#[cfg(test)]
mod tests;
mod write;

pub use adapters::{
    CloudflareControlPlaneClient, HttpRelayMailer, NativeMaintenanceQueue,
    NativeStorageCredentialProbeProvider,
};
/// Parse a `Content-Range: bytes START-END/TOTAL` value into `(start, end, total)`.
///
/// Returns `None` for an unsatisfiable (`bytes */TOTAL`) or malformed value.
pub(crate) use aos_hub_service::fetch::parse_content_range;
pub use fetch::{CoreFetchAdapter, HubSurfaceProvider, into_core_fetch};
pub use http_reindex::{HubHttpClient, HubReindexer, ReqwestOriginFetch};
pub use s3::{S3Fetch, S3Write};
#[cfg(test)]
use s3::{s3_conditional_delete_outcome, url_origin};
pub use write::HubSurfaceWriteProvider;
#[cfg(test)]
use write::LocalFsWrite;

/// Sends an HTTP request without retaining its URL in transport errors.
///
/// Provider URLs can carry short-lived capabilities in their query strings.
/// Reqwest attaches the complete request URL to transport errors by default,
/// so adapters must remove it before adding context or returning the error.
async fn send_without_request_url(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    request
        .send()
        .await
        .map_err(|error| anyhow::Error::new(error.without_url()))
}

/// Loads exact secret-version bindings from an owner-private reference manifest.
///
/// The JSON object maps each opaque provider reference to a local secret-file
/// path. The manifest contains no credential bytes; each referenced file is
/// securely reopened when the exact version is resolved.
///
/// # Errors
///
/// Returns an error when the manifest, a reference, or a secret file is invalid.
pub fn load_secret_version_manifest(path: &Path) -> Result<Arc<dyn SecretVersionResolver>> {
    let manifest = crate::auth::seal::read_secret_file(path)
        .with_context(|| format!("reading secret-version manifest at {}", path.display()))?;
    let paths: std::collections::BTreeMap<String, PathBuf> =
        serde_json::from_slice(&manifest).context("parsing secret-version manifest")?;
    for version_ref in paths.keys() {
        validate_secret_version_ref(version_ref)?;
    }
    Ok(Arc::new(NativeSecretVersionResolver { paths }))
}

struct NativeSecretVersionResolver {
    paths: std::collections::BTreeMap<String, PathBuf>,
}

#[async_trait]
impl SecretVersionResolver for NativeSecretVersionResolver {
    async fn resolve(&self, version_ref: &str) -> Result<ResolvedSecretVersion> {
        validate_secret_version_ref(version_ref)?;
        let path = self
            .paths
            .get(version_ref)
            .context("secret provider has no configured version")?;
        let bytes = crate::auth::seal::read_secret_file_zeroizing(path)
            .context("securely reading configured secret version")?;
        Ok(ResolvedSecretVersion::from_zeroizing(bytes))
    }
}

/// Classifies native filesystem failures before placement failover.
fn native_placement_read_error(error: anyhow::Error) -> anyhow::Error {
    if error
        .chain()
        .any(|cause| cause.is::<aos_hub_service::placement_read::ClassifiedReadError>())
    {
        return error;
    }
    let detail = format!("{error:#}");
    if error
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::fetch::LocalFsReadError>())
        .is_some_and(crate::fetch::LocalFsReadError::is_retryable)
    {
        aos_hub_service::placement_read::retryable_read_error(detail)
    } else {
        aos_hub_service::placement_read::terminal_read_error(detail)
    }
}

/// Map a core [`RateClass`](core_rl::RateClass) to the hub's own
/// [`RateClass`](crate::ratelimit::RateClass).
///
/// The two enums are variant-for-variant mirrors (the core enum was defined to
/// match the native limiter), so this is a 1:1 rename — the shared service
/// currently meters only [`RateClass::CreateOrg`](core_rl::RateClass::CreateOrg),
/// but every variant is mapped so the port is total.
fn map_class(class: core_rl::RateClass) -> crate::ratelimit::RateClass {
    use crate::ratelimit::RateClass as Hub;
    use core_rl::RateClass as Core;
    match class {
        Core::DeviceAuthorization => Hub::DeviceAuthorization,
        Core::MagicLinkEmail => Hub::MagicLinkEmail,
        Core::MagicLinkIp => Hub::MagicLinkIp,
        Core::PasswordEmail => Hub::PasswordEmail,
        Core::PasswordIp => Hub::PasswordIp,
        Core::TokenExchange => Hub::TokenExchange,
        Core::BrowseSearch => Hub::BrowseSearch,
        Core::CreateOrg => Hub::CreateOrg,
        Core::DeviceActivate => Hub::DeviceActivate,
        Core::OidcLogin => Hub::OidcLogin,
    }
}

/// Map the hub's [`RateDecision`](crate::ratelimit::RateDecision) to the core's.
fn map_decision(decision: crate::ratelimit::RateDecision) -> core_rl::RateDecision {
    match decision {
        crate::ratelimit::RateDecision::Allowed => core_rl::RateDecision::Allowed,
        crate::ratelimit::RateDecision::Limited { retry_after } => {
            core_rl::RateDecision::Limited { retry_after }
        }
    }
}

/// The hub's in-process limiter, exposed as the core [`RateLimiter`] port.
///
/// The hub's [`check`](crate::ratelimit::RateLimiter::check) is synchronous (a
/// `Mutex`-guarded counter), so the `async` port method runs it inline and
/// completes immediately.
#[async_trait]
impl core_rl::RateLimiter for crate::ratelimit::RateLimiter {
    async fn check(&self, class: core_rl::RateClass, key: &str, now: i64) -> core_rl::RateDecision {
        map_decision(crate::ratelimit::RateLimiter::check(
            self,
            map_class(class),
            key,
            now,
        ))
    }
}
