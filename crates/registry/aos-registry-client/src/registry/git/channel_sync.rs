//! Ref fetching, channel partition resolution, version selection, and freshness checks.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use futures_util::{StreamExt, stream};

use crate::registry::transport::{self, RegistryRead, RegistryTransport, join_cache_url};
use crate::registry::{channel, dumb_http, repo, verify};
use crate::sync::RegistryVerificationError;
use crate::types::{RegistryConfig, RegistryState, TrackingMode};
use aos_transfer::progress::TransferProgress;

use super::{
    CHANNEL_PARTITION_FETCH_CONCURRENCY, DEFAULT_CHANNEL_MAX_STALENESS_SECONDS, ResolvedHead,
};

/// Returns whether a tracking mode deliberately selects one frozen release.
pub fn tracking_mode_is_immutable_pin(tracking_mode: &TrackingMode) -> bool {
    match tracking_mode {
        TrackingMode::Commit(_) | TrackingMode::Tag(_) => true,
        TrackingMode::Version(req) => version_req_is_exact(req),
        TrackingMode::Default | TrackingMode::Branch(_) | TrackingMode::Channel(_) => false,
    }
}

pub(super) fn version_req_is_exact(req: &semver::VersionReq) -> bool {
    matches!(
        req.comparators.as_slice(),
        [comparator]
            if matches!(comparator.op, semver::Op::Exact)
                && comparator.minor.is_some()
                && comparator.patch.is_some()
    )
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Normalize a git URL by stripping the `git+` prefix if present.
///
/// `git+https://...` -> `https://...`
/// `git+ssh://...` -> `ssh://...`
/// `http(s)://...` -> unchanged for dumb HTTP.
/// `git://...` -> `git://...` (unchanged)
pub(super) fn normalize_git_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("git+") {
        rest.to_string()
    } else {
        url.to_string()
    }
}

/// `true` for plain `http(s)://` URLs (dumb-HTTP candidates).
pub(super) fn is_plain_http_url(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

/// Discovers symbolic HEAD without treating its commit as a selected release.
pub(super) async fn discover_default_channel(
    repo_dir: &Path,
    origin: &str,
    client: &reqwest::Client,
) -> Result<String> {
    if !origin.starts_with("git://") && !origin.starts_with("ssh://") {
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
pub(super) async fn preflight_git_native_http_origin(client: &reqwest::Client, base_url: &str) -> Result<()> {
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
pub(super) async fn probe_static_http_status(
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

/// Initialize a bare git repo at `repo_dir` if it does not already exist.
pub(super) async fn ensure_repo(repo_dir: &Path, _url: &str) -> Result<()> {
    repo::init_bare_sha256(repo_dir).await
}

/// Fetch the refs selected by `tracking_mode` from `url`.
///
/// Builds force (`+`) refspecs and dispatches through [`repo::fetch`], which
/// uses libgit2's smart transport for `git://`/`ssh://` and the pure-Rust
/// dumb-HTTP reader for `http(s)://`. Returns whether the remote roster HEAD
/// was additionally fetched.
pub(super) async fn fetch_refs(
    repo_dir: &Path,
    url: &str,
    tracking_mode: &TrackingMode,
    fetch_roster_head: bool,
    progress: &TransferProgress,
    verified: &mut repo::VerifiedObjectGraph,
    client: &reqwest::Client,
) -> Result<bool> {
    let refspecs: Vec<String> = match tracking_mode {
        // Fetch the specific commit by object id (no local ref).
        TrackingMode::Commit(hash) => vec![hash.clone()],
        TrackingMode::Branch(branch) => {
            vec![format!("+refs/heads/{branch}:refs/remotes/origin/{branch}")]
        }
        TrackingMode::Channel(channel) => vec![
            format!("+refs/heads/{channel}:refs/remotes/origin/{channel}"),
            "+refs/tags/*:refs/tags/*".to_string(),
        ],
        TrackingMode::Tag(tag) => vec![format!("+refs/tags/{tag}:refs/tags/{tag}")],
        // Need all tags to do semver matching.
        TrackingMode::Version(_) => vec!["+refs/tags/*:refs/tags/*".to_string()],
        TrackingMode::Default => {
            bail!("default registry tracking must resolve a release channel before fetching")
        }
    };

    if transport::uses_static_git_reader(url) {
        return dumb_http::fetch_with_optional_head(
            repo_dir,
            url,
            &refspecs,
            Some(progress),
            verified,
            client,
            fetch_roster_head,
        )
        .await
        .with_context(|| format!("fetching from {url}"));
    }

    repo::fetch_with_verified_graph(repo_dir, url, &refspecs, Some(progress.clone()), verified)
        .await
        .with_context(|| format!("fetching from {url}"))?;

    if fetch_roster_head {
        fetch_origin_head(repo_dir, url, progress, verified).await
    } else {
        Ok(false)
    }
}

/// Fetch the remote default `HEAD` into `refs/remotes/origin/HEAD`.
///
/// Returns `Ok(false)` when the origin advertises no `HEAD` (the historical
/// "couldn't find remote ref HEAD" case), so channel/tag/version tracking can
/// fall back to the selected ref.
pub(super) async fn fetch_origin_head(
    repo_dir: &Path,
    url: &str,
    progress: &TransferProgress,
    verified: &mut repo::VerifiedObjectGraph,
) -> Result<bool> {
    match repo::fetch_with_verified_graph(
        repo_dir,
        url,
        &["+HEAD:refs/remotes/origin/HEAD".to_string()],
        Some(progress.clone()),
        verified,
    )
    .await
    {
        Ok(()) => Ok(true),
        Err(err) => {
            let message = err.to_string().to_lowercase();
            if message.contains("head")
                || message.contains("not found")
                || message.contains("couldn't find")
                || message.contains("does not advertise")
            {
                Ok(false)
            } else {
                Err(err).with_context(|| format!("fetching remote roster head from {url}"))
            }
        }
    }
}

pub(super) fn uses_remote_head_roster(tracking_mode: &TrackingMode) -> bool {
    matches!(
        tracking_mode,
        TrackingMode::Tag(_) | TrackingMode::Version(_) | TrackingMode::Channel(_)
    )
}

pub(super) async fn resolve_origin_head(repo_dir: &Path) -> Result<String> {
    repo::rev_parse(repo_dir, "refs/remotes/origin/HEAD")
        .await
        .context("resolving remote roster head")
}

/// Resolve the authenticated commit to use after fetching.
pub(super) async fn resolve_fetch_head(repo_dir: &Path, tracking_mode: &TrackingMode) -> Result<ResolvedHead> {
    let ref_to_resolve = match tracking_mode {
        TrackingMode::Commit(hash) => {
            // Already a commit hash.
            return Ok(ResolvedHead {
                commit: hash.clone(),
                release_tag: None,
            });
        }
        TrackingMode::Branch(branch) | TrackingMode::Channel(branch) => {
            format!("refs/remotes/origin/{branch}")
        }
        TrackingMode::Tag(tag) => {
            return Ok(ResolvedHead {
                commit: resolve_ref_to_commit(repo_dir, &format!("refs/tags/{tag}")).await?,
                release_tag: Some(tag.clone()),
            });
        }
        TrackingMode::Version(req) => {
            // List all tags, parse as semver, pick the best match.
            return resolve_best_version_tag(repo_dir, req).await;
        }
        TrackingMode::Default => {
            bail!("default registry tracking must resolve a signed channel release")
        }
    };

    Ok(ResolvedHead {
        commit: repo::rev_parse(repo_dir, &ref_to_resolve)
            .await
            .with_context(|| format!("resolving ref {ref_to_resolve}"))?,
        release_tag: None,
    })
}

pub(super) async fn resolve_ref_to_commit(repo_dir: &Path, ref_to_resolve: &str) -> Result<String> {
    repo::rev_parse_commit(repo_dir, ref_to_resolve)
        .await
        .with_context(|| format!("resolving ref {ref_to_resolve} to commit"))
}

/// Resolve a channel partition to a verified release.
///
/// Returns the verified release together with the partition tag object id
/// so callers can re-verify the chain after the trust roster is pinned.
pub(super) async fn resolve_channel_head(
    config: &RegistryConfig,
    base_url: &str,
    channel_name: &str,
    repo_dir: &Path,
    trusted_keys: &[String],
    state: &mut RegistryState,
    client: &reqwest::Client,
) -> Result<(verify::VerifiedRelease, String)> {
    if trusted_keys.is_empty() {
        return Err(RegistryVerificationError::MissingChannelTrustedKey {
            registry: config.name.clone(),
        }
        .into());
    }
    let release_tags = semver_tag_object_map(repo_dir).await?;
    let assigned_bucket = match state.bucket {
        Some(bucket) => bucket,
        None => channel::select_registry_bucket(&config.name, &channel::generate_bucket_salt()),
    };
    let engine = std::sync::Arc::new(aos_transfer::TransferEngine::with_http_client(
        aos_transfer::TransferEngineConfig::default(),
        client.clone(),
    ));
    let transport = RegistryTransport::new(base_url)?.with_engine(engine);

    let probes = stream::iter(
        channel::probe_order(assigned_bucket)
            .into_iter()
            .map(|bucket| {
                let transport = transport.clone();
                let relative = channel::partition_path(channel_name, bucket);
                async move {
                    (
                        bucket,
                        transport.read_optional(&relative, 1024 * 1024).await,
                    )
                }
            }),
    )
    .buffered(CHANNEL_PARTITION_FETCH_CONCURRENCY);
    tokio::pin!(probes);

    let mut last_error = None;
    while let Some((bucket, result)) = probes.next().await {
        match result {
            Ok(Some(bytes)) => match verify_channel_partition(
                channel_name,
                bucket,
                repo_dir,
                trusted_keys,
                &release_tags,
                &bytes,
            )
            .await
            {
                Ok(Some((resolved, channel_oid))) => {
                    let floor = state
                        .floor
                        .as_deref()
                        .map(semver::Version::parse)
                        .transpose()
                        .context("parsing registry semver floor")?;
                    channel::check_floor(floor.as_ref(), &resolved.semver)?;

                    state.bucket.get_or_insert(assigned_bucket);
                    state.floor = Some(resolved.semver.to_string());
                    return Ok((resolved, channel_oid));
                }
                Ok(None) => {}
                Err(err) => {
                    last_error = Some(err);
                }
            },
            Ok(None) => {}
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    if let Some(err) = last_error {
        bail!("channel '{channel_name}' has no usable partition: {err}");
    }
    bail!("channel '{channel_name}' has no usable partition")
}

/// Verifies one fetched partition against its channel name and release tag.
///
/// The exact response bytes are hashed into the local object store before the
/// signed channel-tag to release-tag chain is checked.
pub(super) async fn verify_channel_partition(
    channel_name: &str,
    bucket: u8,
    repo_dir: &Path,
    trusted_keys: &[String],
    release_tags: &BTreeMap<String, semver::Version>,
    bytes: &[u8],
) -> Result<Option<(verify::VerifiedRelease, String)>> {
    let partition = channel::partition_path(channel_name, bucket);
    let content = String::from_utf8_lossy(bytes);
    let tag = verify::parse_tag_object(&content)
        .with_context(|| format!("parsing channel partition {partition}"))?;
    verify::verify_name_binding(&tag, channel_name)?;
    if tag.target_type != verify::TagTarget::Tag {
        bail!(
            "channel partition {partition} targets {:?}, expected tag",
            tag.target_type,
        );
    }
    let Some(release) = release_tags.get(&tag.object) else {
        return Ok(None);
    };

    let channel_oid = repo::hash_tag_object(repo_dir, bytes)
        .await
        .context("hashing channel partition tag object")?;
    verify::verify_tag_chain(
        repo_dir,
        &channel_oid,
        channel_name,
        &release.to_string(),
        trusted_keys,
    )
    .map(|release| Some((release, channel_oid)))
}

/// Map every semver-named tag's *tag object id* to its parsed version.
pub(super) async fn semver_tag_object_map(repo_dir: &Path) -> Result<BTreeMap<String, semver::Version>> {
    repo::semver_tag_object_map(repo_dir)
        .await
        .context("listing tags for channel resolution")
}

/// Delete `releases/<X>/<Y>/<Z>` directories for releases the client no
/// longer needs as delta bases (everything outside the retained set).
pub(super) async fn prune_unretained_release_dirs(repo_dir: &Path, retained: &[String]) -> Result<()> {
    let releases = repo_dir.join("releases");
    if !releases.exists() {
        return Ok(());
    }
    let retained: std::collections::HashSet<_> = retained.iter().cloned().collect();
    let mut major_dirs = tokio::fs::read_dir(&releases)
        .await
        .with_context(|| format!("reading {}", releases.display()))?;
    while let Some(major) = major_dirs.next_entry().await? {
        if !major.file_type().await?.is_dir() {
            continue;
        }
        let mut minor_dirs = tokio::fs::read_dir(major.path()).await?;
        while let Some(minor) = minor_dirs.next_entry().await? {
            if !minor.file_type().await?.is_dir() {
                continue;
            }
            let mut patch_dirs = tokio::fs::read_dir(minor.path()).await?;
            while let Some(patch) = patch_dirs.next_entry().await? {
                if !patch.file_type().await?.is_dir() {
                    continue;
                }
                let version = format!(
                    "{}.{}.{}",
                    major.file_name().to_string_lossy(),
                    minor.file_name().to_string_lossy(),
                    patch.file_name().to_string_lossy(),
                );
                if !retained.contains(&version) {
                    tokio::fs::remove_dir_all(patch.path())
                        .await
                        .with_context(|| format!("removing {}", patch.path().display()))?;
                }
            }
        }
    }
    Ok(())
}

/// Find the best tag matching a semver constraint.
///
/// Lists all tags in the repo, parses each as semver (stripping `v` prefix),
/// filters by the constraint, and resolves the latest matching tag's commit.
pub(super) async fn resolve_best_version_tag(
    repo_dir: &Path,
    req: &semver::VersionReq,
) -> Result<ResolvedHead> {
    let tags = repo::tag_names(repo_dir)
        .await
        .context("listing tags for version matching")?;

    let mut best: Option<(semver::Version, String)> = None;

    for tag in &tags {
        let tag = tag.trim();
        if tag.is_empty() {
            continue;
        }
        if let Some(ver) = parse_tag_as_semver(tag) {
            if req.matches(&ver) {
                match &best {
                    Some((best_ver, _)) if ver > *best_ver => {
                        best = Some((ver, tag.to_string()));
                    }
                    None => {
                        best = Some((ver, tag.to_string()));
                    }
                    _ => {}
                }
            }
        }
    }

    let (_, best_tag) = best.ok_or_else(|| {
        anyhow::anyhow!(
            "no tags matching version constraint '{}' found in registry",
            req,
        )
    })?;

    Ok(ResolvedHead {
        commit: resolve_ref_to_commit(repo_dir, &format!("refs/tags/{best_tag}")).await?,
        release_tag: Some(best_tag),
    })
}

/// Parse a tag string as a semver `Version`, stripping a leading `v` prefix,
/// removing leading zeros from components (e.g. `02` -> `2`), and appending
/// `.0` for two-component versions like `2026.02`.
pub fn parse_tag_as_semver(tag: &str) -> Option<semver::Version> {
    let stripped = tag.strip_prefix('v').unwrap_or(tag);
    let parts: Vec<&str> = stripped.split('.').collect();
    let normalized: Vec<String> = parts
        .iter()
        .map(|p| {
            p.parse::<u64>()
                .map(|n| n.to_string())
                .unwrap_or_else(|_| p.to_string())
        })
        .collect();

    let semver_str = if normalized.len() == 2 {
        format!("{}.{}.0", normalized[0], normalized[1])
    } else if normalized.len() == 3 {
        format!("{}.{}.{}", normalized[0], normalized[1], normalized[2])
    } else {
        return None;
    };

    semver::Version::parse(&semver_str).ok()
}

/// Decide whether a successful channel resolution counts as a fresh
/// observation (and should update `last_update`).
///
/// A first sync or an advanced release is always fresh. An unchanged
/// release is acceptable only while the previous successful observation is
/// within the staleness window: a frozen-but-valid channel pointer must not
/// keep renewing its own freshness forever. A release below the previous
/// floor is rejected outright.
pub(super) fn channel_success_freshness_at(
    config: &RegistryConfig,
    state: &RegistryState,
    previous_floor: Option<&str>,
    resolved: &semver::Version,
    now_secs: u64,
) -> Result<bool> {
    let Some(previous_floor) = previous_floor else {
        return Ok(true);
    };
    let previous_floor = semver::Version::parse(previous_floor)
        .with_context(|| format!("parsing registry semver floor {previous_floor}"))?;
    if resolved > &previous_floor {
        return Ok(true);
    }
    if resolved < &previous_floor {
        bail!(
            "registry '{}' channel resolved release {resolved} below monotonic floor {previous_floor}",
            config.name,
        );
    }

    let max_staleness = config
        .max_staleness_seconds
        .unwrap_or(DEFAULT_CHANNEL_MAX_STALENESS_SECONDS);
    let Some(last_update) = state.last_update.as_deref() else {
        bail!(
            "registry '{}' channel refresh resolved unchanged release {resolved}, but no previous \
             successful freshness observation exists",
            config.name,
        );
    };
    let last_update_secs = parse_iso8601_utc_secs(last_update).with_context(|| {
        format!(
            "registry '{}' channel refresh resolved unchanged release {resolved}, but \
             last_update '{last_update}' could not be parsed for freshness evaluation",
            config.name,
        )
    })?;
    let age = now_secs.saturating_sub(last_update_secs);
    if age > max_staleness {
        bail!(
            "registry '{}' channel refresh resolved unchanged release {resolved}; last successful \
             freshness observation is stale ({age}s old, max_staleness_seconds={max_staleness}); \
             refusing to accept a frozen-but-valid channel pointer",
            config.name,
        );
    }

    Ok(false)
}


pub(super) fn channel_refresh_error(
    config: &RegistryConfig,
    state: &RegistryState,
    phase: &str,
    err: anyhow::Error,
) -> anyhow::Error {
    channel_refresh_error_at(config, state, phase, err, unix_now_secs())
}

/// Build the channel refresh failure message, annotating it with the age of
/// the last successful freshness observation relative to `now_secs` so
/// operators can tell a transient failure from a dangerously stale channel.
pub(super) fn channel_refresh_error_at(
    config: &RegistryConfig,
    state: &RegistryState,
    phase: &str,
    err: anyhow::Error,
    now_secs: u64,
) -> anyhow::Error {
    let max_staleness = config
        .max_staleness_seconds
        .unwrap_or(DEFAULT_CHANNEL_MAX_STALENESS_SECONDS);
    let cause = format!("{err:#}");

    let Some(last_update) = state.last_update.as_deref() else {
        return anyhow::anyhow!(
            "registry '{}' channel refresh failed while {phase}, and no previous successful \
             freshness observation exists: {cause}",
            config.name,
        );
    };

    let last_update_secs = match parse_iso8601_utc_secs(last_update) {
        Ok(secs) => secs,
        Err(parse_err) => {
            return anyhow::anyhow!(
                "registry '{}' channel refresh failed while {phase}, and last_update '{}' \
                 could not be parsed for freshness evaluation: {parse_err:#}; original error: {cause}",
                config.name,
                last_update,
            );
        }
    };
    let age = now_secs.saturating_sub(last_update_secs);

    if age > max_staleness {
        anyhow::anyhow!(
            "registry '{}' channel refresh failed while {phase}; last successful freshness \
             observation is stale ({age}s old, max_staleness_seconds={max_staleness}): {cause}",
            config.name,
        )
    } else {
        anyhow::anyhow!(
            "registry '{}' channel refresh failed while {phase}; last successful freshness \
             observation is {age}s old (max_staleness_seconds={max_staleness}): {cause}",
            config.name,
        )
    }
}

use aos_core::time::{format_iso8601_utc, parse_iso8601_utc_secs, unix_now_secs};

/// Return the current timestamp in ISO 8601 format.
pub(super) fn chrono_now() -> String {
    format_iso8601_utc(unix_now_secs())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

