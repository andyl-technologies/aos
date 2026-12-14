//! Registry origin URL normalization, default-channel discovery, and dumb-HTTP preflight probing.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_format::url_scheme::{
    has_url_scheme_prefix, is_http_or_https_url, strip_url_scheme_prefix,
};

use crate::registry::repo;
use crate::registry::transport::{RegistryTransport, join_cache_url};

/// Normalize a git URL by stripping the `git+` prefix if present.
///
/// `git+https://...` -> `https://...`
/// `git+ssh://...` -> `ssh://...`
/// `http(s)://...` -> unchanged for dumb HTTP.
/// `git://...` -> `git://...` (unchanged)
pub(in crate::registry::git) fn normalize_git_url(url: &str) -> String {
    strip_url_scheme_prefix(url, "git+")
        .unwrap_or(url)
        .to_string()
}

/// `true` for plain `http(s)://` URLs (dumb-HTTP candidates).
pub(in crate::registry::git) fn is_plain_http_url(url: &str) -> bool {
    is_http_or_https_url(url)
}

/// Discovers symbolic HEAD without treating its commit as a selected release.
pub(in crate::registry::git) async fn discover_default_channel(
    repo_dir: &Path,
    origin: &str,
    client: &reqwest::Client,
) -> Result<String> {
    if !has_url_scheme_prefix(origin, "git://") && !has_url_scheme_prefix(origin, "ssh://") {
        let engine = std::sync::Arc::new(aos_transfer::TransferEngine::with_http_client(
            aos_transfer::TransferEngineConfig::default(),
            client.clone(),
        ));
        return RegistryTransport::new(origin)?
            .with_engine(engine)
            .default_channel()
            .await;
    }

    let repo_dir = repo_dir.to_path_buf();
    let origin = origin.to_string();
    tokio::task::spawn_blocking(move || {
        let repository = git2::Repository::open_bare(&repo_dir)?;
        let mut remote = repository.remote_anonymous(&origin)?;
        let mut callbacks = git2::RemoteCallbacks::new();
        callbacks.credentials(repo::credentials);
        let connection = remote.connect_auth(git2::Direction::Fetch, Some(callbacks), None)?;
        let reference = connection
            .list()?
            .iter()
            .find(|reference| reference.name() == "HEAD")
            .context("registry does not advertise HEAD")?;
        let channel = reference
            .symref_target()
            .and_then(|target| target.strip_prefix("refs/heads/"))
            .context("registry HEAD must identify a default release channel")?;
        crate::types::validate_channel_name(channel)?;
        Ok(channel.to_string())
    })
    .await
    .context("default channel discovery task failed")?
}

/// Probe an HTTP origin to confirm it serves the git-native dumb-HTTP
/// layout (`HEAD` and `info/refs`).
///
/// Detects the retired bundle-mode registry layout (`bundle-list.toml`)
/// and fails with a dedicated migration message for it.
pub(in crate::registry::git) async fn preflight_git_native_http_origin(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<()> {
    let head_url = join_cache_url(base_url, "HEAD");
    let refs_url = join_cache_url(base_url, "info/refs");
    let legacy_url = join_cache_url(base_url, "bundle-list.toml");

    let head_status = probe_static_http_status(client, &head_url).await?;
    let refs_status = probe_static_http_status(client, &refs_url).await?;
    if head_status.is_success() && refs_status.is_success() {
        return Ok(());
    }

    let legacy_status = probe_static_http_status(client, &legacy_url).await?;
    if legacy_status.is_success() {
        bail!(
            "registry origin {base_url} is a legacy bundle-mode registry (`bundle-list.toml` exists) \
             but this apm no longer supports the bundle/creation_token registry model. \
             Upgrade the registry origin to the git-native sha256 dumb-HTTP layout, or use an older apm only with legacy mirrors before cutover."
        );
    }

    bail!(
        "registry origin {base_url} is not a git-native AOS registry: expected dumb-HTTP git files \
         HEAD and info/refs, got HEAD {head_status} and info/refs {refs_status}"
    );
}

/// HEAD-probe a static file URL, retrying with GET when the host rejects
/// HEAD with 405.
async fn probe_static_http_status(
    client: &reqwest::Client,
    url: &str,
) -> Result<reqwest::StatusCode> {
    let response = client
        .head(url)
        .send()
        .await
        .with_context(|| format!("probing {url}"))?;
    if response.status() != reqwest::StatusCode::METHOD_NOT_ALLOWED {
        return Ok(response.status());
    }

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("probing {url}"))?;
    Ok(response.status())
}
