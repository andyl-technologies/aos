//! Ref fetching, channel partition resolution, version selection, and freshness checks.

mod freshness;
mod url;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use futures_util::{StreamExt, stream};

use crate::registry::transport::{self, RegistryTransport};
use crate::registry::{channel, dumb_http, repo, verify};
use crate::sync::RegistryVerificationError;
use crate::types::{RegistryConfig, RegistryState, TrackingMode};
use aos_transfer::progress::TransferProgress;

use super::{CHANNEL_PARTITION_FETCH_CONCURRENCY, ResolvedHead};

pub use freshness::tracking_mode_is_immutable_pin;
pub(super) use freshness::{channel_refresh_error, channel_success_freshness_at, chrono_now};
#[cfg(test)]
pub(super) use freshness::{channel_refresh_error_at, version_req_is_exact};
pub(super) use url::{
    discover_default_channel, is_plain_http_url, normalize_git_url,
    preflight_git_native_http_origin,
};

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
pub(super) async fn resolve_fetch_head(
    repo_dir: &Path,
    tracking_mode: &TrackingMode,
) -> Result<ResolvedHead> {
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
pub(super) async fn semver_tag_object_map(
    repo_dir: &Path,
) -> Result<BTreeMap<String, semver::Version>> {
    repo::semver_tag_object_map(repo_dir)
        .await
        .context("listing tags for channel resolution")
}

/// Delete `releases/<X>/<Y>/<Z>` directories for releases the client no
/// longer needs as delta bases (everything outside the retained set).
pub(super) async fn prune_unretained_release_dirs(
    repo_dir: &Path,
    retained: &[String],
) -> Result<()> {
    let releases = repo_dir.join("releases");
    let mut major_dirs = match tokio::fs::read_dir(&releases).await {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading {}", releases.display()));
        }
    };
    let retained: std::collections::HashSet<_> = retained.iter().cloned().collect();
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
        if let Some(ver) = parse_tag_as_semver(tag)
            && req.matches(&ver)
        {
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
