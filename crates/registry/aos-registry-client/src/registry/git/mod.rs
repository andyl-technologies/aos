//! Native git/dumb-HTTP transport for registry sync.
//!
//! Used when a registry is configured with `git://`, `git+https://`, or
//! `git+ssh://` URL schemes. Runs `git fetch` directly against a git server,
//! verifies commit signatures and fast-forward constraints, and extracts
//! package TOML files into the local registry cache.
//!
//! What gets fetched is selected by the registry's [`TrackingMode`]: a
//! pinned commit, a branch head, a specific tag, the best tag matching a
//! semver constraint, the remote default channel, or an explicit channel. Channel
//! tracking is the production rollout path: the host's partition object is
//! fetched from the static origin, its signed channel-tag -> release-tag
//! chain is verified, and freshness/monotonic-floor rules guard against
//! frozen or rolled-back channel pointers.
//!
//! All modes share the same fail-closed trust model: the new head commit
//! must be signed by a trusted key, must fast-forward from the last
//! verified commit, and only then is the head's committed `keys.toml`
//! roster pinned into the writable trusted-key store (in-band key
//! rotation). See [`sync_git`] for the full sequence.

mod channel_sync;
mod extract;
mod trust;

pub use channel_sync::{parse_tag_as_semver, tracking_mode_is_immutable_pin};
pub use extract::extract_registry_root;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use crate::registry::{channel, fetch, keys, repo, tuf, verify};
use crate::security::KeyStore;
use crate::sync::{RegistryVerificationError, SyncResult};
use crate::types::{RegistryConfig, RegistryState, TrackingMode};
use aos_core::time::unix_now_secs;
use aos_transfer::progress::TransferObserver;

use channel_sync::*;
use extract::*;
use trust::*;

// Types

/// A tracking target resolved to a concrete commit, plus the release tag
/// it came from when the target was tag-shaped.
pub(super) struct ResolvedHead {
    pub(super) commit: String,
    pub(super) release_tag: Option<String>,
}

/// Default freshness window (14 days) for channel-tracked registries when
/// `max_staleness_seconds` is not configured.
pub(super) const DEFAULT_CHANNEL_MAX_STALENESS_SECONDS: u64 = 14 * 24 * 60 * 60;

/// Maximum number of static channel partitions fetched concurrently.
///
/// The protocol fixes this set at 256 tiny objects. Fetching the whole set in
/// one bounded wave keeps a corrupt or incompletely published channel from
/// multiplying a CDN miss latency across several serial waves.
pub(super) const CHANNEL_PARTITION_FETCH_CONCURRENCY: usize = channel::PARTITION_COUNT;

// Main sync flow

/// Sync a git-transport registry.
///
/// Full flow:
/// 1. Ensure local bare git repo exists; assemble the trusted key set
/// 2. Fetch refs (tag pin, branch tracking, channel data, or default)
/// 3. Verify and fast-forward the current roster head
/// 4. Pin the roster's `keys.toml` into the writable trusted-key store
/// 5. Resolve and verify the selected release commit/tag/channel against
///    the post-roster trusted set
/// 6. Enforce fast-forward from last known selected commit
/// 7. Extract package TOML files into the cache directory
///
/// Verification is fail-closed: a registry config without a
/// `[registry.signing]` section enforces signatures, and only an explicit
/// `required = false` opts out. Roster changes are accepted only when
/// delivered as a fast-forward in a head commit signed by an
/// already-trusted key, which gives in-band key rotation its continuity
/// guarantee.
///
/// On success, `state` is updated in place with the new commit, channel
/// floor/bucket, retained release set, and (when the observation counts as
/// fresh) the last-update timestamp; the caller persists it.
///
/// # Errors
///
/// Returns an error when enforcement is on but no trusted key is available,
/// the local git is not sha256-capable, the origin is not a git-native
/// registry (or is a legacy bundle-mode origin), fetching or channel
/// resolution fails (including stale-channel and monotonic-floor
/// violations), the head commit is not signed by a trusted key, the new
/// commit is not a fast-forward of the previous one, the head lacks a
/// usable `keys.toml` roster under enforcement, or extracting the registry
/// tree into the cache fails.
pub async fn sync_git(
    config: &RegistryConfig,
    tracking_mode: &TrackingMode,
    cache_dir: &Path,
    registries_dir: &Path,
    trusted_keys_dirs: &[PathBuf],
    state: &mut RegistryState,
    observer: &dyn TransferObserver,
) -> Result<SyncResult> {
    sync_git_with_continuity(
        config,
        tracking_mode,
        GitSyncDirectories {
            cache_dir,
            registries_dir,
            trusted_keys_dirs,
        },
        state,
        observer,
        SyncContinuity::default(),
    )
    .await
}

/// Host directories used during a git registry synchronization.
#[derive(Clone, Copy, Debug)]
pub struct GitSyncDirectories<'a> {
    /// Base cache directory where per-registry bare repos and extracted catalogs live.
    pub cache_dir: &'a Path,
    /// Directory holding configured registry definitions and mirror lists.
    pub registries_dir: &'a Path,
    /// Ordered search directories for trusted signing keys.
    pub trusted_keys_dirs: &'a [PathBuf],
}

/// Additional consumer cursors that must advance before extracted metadata or
/// rotated trust keys can be published.
#[derive(Default)]
pub struct SyncContinuity<'a> {
    /// Other consumer's verified roster commit.
    pub roster: Option<&'a str>,
    /// Other consumer's selected commit when tracking the same source.
    pub selected: Option<&'a str>,
    /// Frozen selected commit that must not change, even by fast-forward.
    pub exact_selected: Option<&'a str>,
    /// Previously accepted live TUF root, independent of selection ancestry.
    pub tuf_previous: Option<&'a str>,
}

/// Synchronizes with another consumer's continuity anchors in the same trust
/// transaction. Used by independent image selection without changing APM state.
///
/// # Errors
///
/// Returns the same errors as [`sync_git`], including refusal of a new roster
/// or selected release that does not descend from an additional anchor.
pub async fn sync_git_with_continuity(
    config: &RegistryConfig,
    tracking_mode: &TrackingMode,
    directories: GitSyncDirectories<'_>,
    state: &mut RegistryState,
    observer: &dyn TransferObserver,
    continuity: SyncContinuity<'_>,
) -> Result<SyncResult> {
    let progress = observer.transfer(&format!("Updating registry '{}'", config.name), 0);

    let mut prepared =
        prepare_sync_context(config, tracking_mode, &directories, state, &progress).await?;

    let roster_step =
        fetch_and_verify_roster(config, &mut prepared, state, &continuity, &progress).await?;

    let release_step = resolve_and_verify_release(
        config,
        &mut prepared,
        &roster_step,
        state,
        &continuity,
        observer,
        &progress,
    )
    .await?;

    install_catalog_and_update_state(
        config,
        &directories,
        &mut prepared,
        VerifiedSyncCommit {
            roster: roster_step,
            release: release_step,
        },
        state,
        observer,
        &progress,
    )
    .await
}

struct VerifiedSyncCommit {
    roster: VerifiedRosterStep,
    release: VerifiedReleaseStep,
}

struct PreparedSync {
    git_url: String,
    repo_dir: PathBuf,
    key_store: KeyStore,
    enforcing: bool,
    trusted_keys: Vec<String>,
    client: reqwest::Client,
    implicit_default: bool,
    tracking_mode: TrackingMode,
    previous_selected_commit: Option<String>,
    previous_floor: Option<String>,
    retained_before: Vec<semver::Version>,
    verified_objects: repo::VerifiedObjectGraph,
}

struct VerifiedRosterStep {
    pre_resolved_head: Option<ResolvedHead>,
    roster_commit: String,
    post_pin_trusted_keys: Vec<String>,
    pending_roster: Option<keys::KeysToml>,
}

struct VerifiedReleaseStep {
    new_commit: String,
    record_successful_freshness: bool,
    release_trust: Option<crate::registry::ReleaseTrustReceipt>,
    verified_tuf: Option<aos_registry_format::tuf::VerifiedMetadata>,
}

async fn prepare_sync_context(
    config: &RegistryConfig,
    tracking_mode: &TrackingMode,
    directories: &GitSyncDirectories<'_>,
    state: &RegistryState,
    progress: &aos_transfer::progress::TransferProgress,
) -> Result<PreparedSync> {
    let git_url = normalize_git_url(&config.url);
    let repo_dir = directories.cache_dir.join(&config.name).join("repo.git");

    progress.activity_phase("Preparing registry update");
    let key_store = KeyStore::new(directories.trusted_keys_dirs.to_vec());
    let enforcing = signing_enforced(config);
    let trusted_keys = assemble_trusted_set(&key_store, config)?;
    if enforcing && trusted_keys.is_empty() {
        return Err(RegistryVerificationError::MissingTrustedKey {
            registry: config.name.clone(),
        }
        .into());
    }

    let client = aos_transfer::http_client::default_client()?;
    if is_plain_http_url(&config.url) {
        preflight_git_native_http_origin(&client, &git_url).await?;
    }
    ensure_repo(&repo_dir, &git_url).await?;

    // HEAD identifies a channel; its frontier commit supplies trust metadata,
    // while package contents are selected only by the signed partition chain.
    let implicit_default = matches!(tracking_mode, TrackingMode::Default);
    let effective_tracking = if implicit_default {
        let channel = match state.default_channel.as_ref() {
            Some(channel) => {
                crate::types::validate_channel_name(channel)
                    .context("persisted default registry channel is invalid")?;
                channel.clone()
            }
            None => discover_default_channel(&repo_dir, &git_url, &client).await?,
        };
        TrackingMode::Channel(channel)
    } else {
        tracking_mode.clone()
    };

    let previous_selected_commit = state.last_commit.clone();
    let previous_floor = state.floor.clone();
    let mut retained_before = fetch::parse_retained(&state.retained)?;
    if let Some(floor) = state.floor.as_deref() {
        let floor = semver::Version::parse(floor)
            .with_context(|| format!("parsing registry semver floor {floor}"))?;
        if !retained_before.contains(&floor) {
            retained_before.push(floor);
        }
    }

    // Reuse prior graph checks only when all object database bytes still match.
    let verified_objects = repo::VerifiedObjectGraph::load(&repo_dir).await;

    Ok(PreparedSync {
        git_url,
        repo_dir,
        key_store,
        enforcing,
        trusted_keys,
        client,
        implicit_default,
        tracking_mode: effective_tracking,
        previous_selected_commit,
        previous_floor,
        retained_before,
        verified_objects,
    })
}

async fn fetch_and_verify_roster(
    config: &RegistryConfig,
    prepared: &mut PreparedSync,
    state: &RegistryState,
    continuity: &SyncContinuity<'_>,
    progress: &aos_transfer::progress::TransferProgress,
) -> Result<VerifiedRosterStep> {
    progress.phase("Fetching registry objects");
    let fetch_roster_head = prepared.enforcing && uses_remote_head_roster(&prepared.tracking_mode);
    let fetched_roster_head = if matches!(prepared.tracking_mode, TrackingMode::Channel(_)) {
        match fetch_refs(
            &prepared.repo_dir,
            &prepared.git_url,
            &prepared.tracking_mode,
            fetch_roster_head,
            progress,
            &mut prepared.verified_objects,
            &prepared.client,
        )
        .await
        {
            Ok(fetched_roster_head) => fetched_roster_head,
            Err(err) => {
                return Err(channel_refresh_error(
                    config,
                    state,
                    "fetching git refs",
                    err,
                ));
            }
        }
    } else {
        fetch_refs(
            &prepared.repo_dir,
            &prepared.git_url,
            &prepared.tracking_mode,
            fetch_roster_head,
            progress,
            &mut prepared.verified_objects,
            &prepared.client,
        )
        .await?
    };

    progress.activity_phase("Verifying registry trust");
    let channel_roster_head = if let TrackingMode::Channel(channel_name) = &prepared.tracking_mode {
        if !fetched_roster_head {
            Some(
                resolve_ref_to_commit(
                    &prepared.repo_dir,
                    &format!("refs/remotes/origin/{channel_name}"),
                )
                .await?,
            )
        } else {
            None
        }
    } else {
        None
    };

    // Resolve the current roster head separately from the selected
    // release. Tag, version, and channel tracking may keep package contents
    // pinned to an old release while trust metadata continues to advance on
    // the registry head.
    let pre_resolved_head = if matches!(prepared.tracking_mode, TrackingMode::Channel(_)) {
        None
    } else {
        Some(resolve_fetch_head(&prepared.repo_dir, &prepared.tracking_mode).await?)
    };
    let roster_commit = if fetched_roster_head {
        resolve_origin_head(&prepared.repo_dir).await?
    } else if let Some(commit) = channel_roster_head {
        commit
    } else {
        pre_resolved_head
            .as_ref()
            .map(|head| head.commit.clone())
            .unwrap_or_default()
    };

    // Pin the verified roster. The roster cursor has its own
    // anti-rollback state because selected release commits can remain fixed
    // under tag/version/channel tracking.
    let mut post_pin_trusted_keys = prepared.trusted_keys.clone();
    let mut pending_roster = None;
    if prepared.enforcing {
        verify_head_commit(&prepared.repo_dir, &roster_commit, &prepared.trusted_keys)?;
        let previous_roster_commit = state
            .last_roster_commit
            .as_ref()
            .or(state.last_commit.as_ref());
        if let Some(old_commit) = previous_roster_commit {
            enforce_fast_forward(&prepared.repo_dir, old_commit, &roster_commit).await?;
        }
        if let Some(anchor) = continuity.roster {
            enforce_fast_forward(&prepared.repo_dir, anchor, &roster_commit).await?;
        }
        let roster = load_verified_roster(config, &prepared.repo_dir, &roster_commit)?;
        post_pin_trusted_keys = trusted_keys_from_roster(config, &roster)?;
        pending_roster = Some(roster);
    }

    Ok(VerifiedRosterStep {
        pre_resolved_head,
        roster_commit,
        post_pin_trusted_keys,
        pending_roster,
    })
}

async fn resolve_and_verify_release(
    config: &RegistryConfig,
    prepared: &mut PreparedSync,
    roster_step: &VerifiedRosterStep,
    state: &mut RegistryState,
    continuity: &SyncContinuity<'_>,
    observer: &dyn TransferObserver,
    progress: &aos_transfer::progress::TransferProgress,
) -> Result<VerifiedReleaseStep> {
    let mut record_successful_freshness = true;
    let resolved_head = if let TrackingMode::Channel(channel_name) = &prepared.tracking_mode {
        progress.activity_phase("Resolving signed release channel");
        match resolve_channel_head(
            config,
            &prepared.git_url,
            channel_name,
            &prepared.repo_dir,
            &roster_step.post_pin_trusted_keys,
            state,
            &prepared.client,
        )
        .await
        {
            Ok((resolved, _channel_oid)) => {
                record_successful_freshness = channel_success_freshness_at(
                    config,
                    state,
                    prepared.previous_floor.as_deref(),
                    &resolved.semver,
                    unix_now_secs(),
                )?;
                resolved_head_from_verified_release(resolved)
            }
            Err(err) => {
                return Err(channel_refresh_error(
                    config,
                    state,
                    "resolving channel partition",
                    err,
                ));
            }
        }
    } else {
        let Some(resolved) = roster_step.pre_resolved_head.as_ref() else {
            bail!("internal error: non-channel tracking did not resolve before roster pinning");
        };
        ResolvedHead {
            commit: resolved.commit.clone(),
            release_tag: resolved.release_tag.clone(),
        }
    };
    let ResolvedHead {
        commit: new_commit,
        release_tag,
    } = resolved_head;

    if matches!(prepared.tracking_mode, TrackingMode::Channel(_)) {
        let target = state
            .floor
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("channel resolution did not persist a semver floor"))?;
        let target = semver::Version::parse(target)
            .with_context(|| format!("parsing resolved channel release {target}"))?;
        let release_ref = format!("refs/tags/{target}");
        if !prepared
            .verified_objects
            .missing_objects(&[release_ref])
            .await?
            .is_empty()
        {
            fetch::resolve_objects_with_progress(
                &prepared.repo_dir,
                &prepared.git_url,
                &target,
                &prepared.retained_before,
                observer,
                Some(progress),
            )
            .await?;
        }
    }

    progress.activity_phase("Verifying registry release");

    // Verify the selected release commit. When the selected commit is also
    // the roster commit, the pre-pin signature check above is the continuity
    // check that authorizes the roster update; otherwise releases are checked
    // against the freshly pinned roster.
    if prepared.enforcing {
        let selected_trusted_keys = if new_commit == roster_step.roster_commit {
            &prepared.trusted_keys
        } else {
            &roster_step.post_pin_trusted_keys
        };
        verify_head_commit(&prepared.repo_dir, &new_commit, selected_trusted_keys)?;
    }

    // Enforce selected-release fast-forward and continuity anchors.
    if let Some(ref old_commit) = state.last_commit {
        enforce_fast_forward(&prepared.repo_dir, old_commit, &new_commit).await?;
    }
    if let Some(anchor) = continuity.selected {
        enforce_fast_forward(&prepared.repo_dir, anchor, &new_commit).await?;
    }
    if let Some(anchor) = continuity.exact_selected {
        ensure!(
            anchor == new_commit,
            "immutable image release changed its commit"
        );
    }

    let release_trust = if prepared.enforcing {
        if let Some(release_tag) = release_tag.as_deref() {
            verify_release_tag(
                &prepared.repo_dir,
                release_tag,
                &roster_step.post_pin_trusted_keys,
            )?;
            let tag_signer_key = verified_release_tag_signer(
                &prepared.repo_dir,
                release_tag,
                &config.name,
                &roster_step.post_pin_trusted_keys,
            )?;
            Some(crate::registry::ReleaseTrustReceipt {
                schema: "aos.registry-release-trust/v1".to_string(),
                registry: config.name.clone(),
                release_tag: release_tag.to_string(),
                commit: new_commit.clone(),
                tag_signer_key,
            })
        } else {
            None
        }
    } else {
        None
    };

    let verified_tuf = if prepared.enforcing {
        let enforce_tuf_expiry = !tracking_mode_is_immutable_pin(&prepared.tracking_mode);
        tuf::verify_commit_metadata(&tuf::CommitMetadataVerification {
            repo_dir: &prepared.repo_dir,
            registry: &config.name,
            commit: &new_commit,
            previous_commit: continuity
                .tuf_previous
                .or(prepared.previous_selected_commit.as_deref()),
            trusted_keys: &roster_step.post_pin_trusted_keys,
            state,
            now_secs: unix_now_secs(),
            enforce_expiry: enforce_tuf_expiry,
        })?
    } else {
        None
    };

    Ok(VerifiedReleaseStep {
        new_commit,
        record_successful_freshness,
        release_trust,
        verified_tuf,
    })
}

async fn install_catalog_and_update_state(
    config: &RegistryConfig,
    directories: &GitSyncDirectories<'_>,
    prepared: &mut PreparedSync,
    verified: VerifiedSyncCommit,
    state: &mut RegistryState,
    observer: &dyn TransferObserver,
    progress: &aos_transfer::progress::TransferProgress,
) -> Result<SyncResult> {
    let VerifiedSyncCommit {
        roster: roster_step,
        release:
            VerifiedReleaseStep {
                new_commit,
                record_successful_freshness,
                release_trust,
                verified_tuf,
            },
    } = verified;

    // Extract authenticated tree files used by consumers.
    progress.activity_phase("Installing registry catalog");
    let registry_cache_dir = directories.cache_dir.join(&config.name);
    let packages_dir = registry_cache_dir.join("packages");
    let old_packages = count_toml_files(&packages_dir).await;
    let release_trust_path = registry_cache_dir.join(crate::registry::RELEASE_TRUST_RECEIPT);
    // A receipt describes the complete extracted cache tree, so invalidate the
    // previous one before replacing any member. A failed or interrupted
    // extraction must never leave old release identity beside new bytes.
    remove_release_trust_receipt(&release_trust_path)?;
    extract_packages(&prepared.repo_dir, &new_commit, &packages_dir).await?;
    extract_store(
        &prepared.repo_dir,
        &new_commit,
        &registry_cache_dir.join("store"),
    )
    .await?;
    extract_provenance(
        &prepared.repo_dir,
        &new_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await?;
    extract_registry_cache_trust(&prepared.repo_dir, &new_commit, &registry_cache_dir).await?;
    if let Some(receipt) = release_trust {
        write_release_trust_receipt(
            &release_trust_path,
            &serde_json::to_vec(&receipt).context("serializing signed-release trust receipt")?,
        )?;
    }
    let new_packages = count_toml_files(&packages_dir).await;

    // Materialise root registry files so resolve_mirror and trust roster
    // helpers can read the authenticated tree after sync. Without
    // registry.toml, the only cache fallback is the registry URL itself, which
    // fails for git:// transports.
    let registry_root_target = directories.registries_dir.join(&config.name);
    extract_registry_root(&prepared.repo_dir, &new_commit, &registry_root_target).await?;

    let (added, updated, removed) = compute_package_delta(
        state.last_commit.as_deref(),
        &new_commit,
        old_packages,
        new_packages,
    );

    if let Some(version) = state.floor.as_deref() {
        let version = semver::Version::parse(version)
            .with_context(|| format!("parsing retained target release {version}"))?;
        state.retained = fetch::retained_set(&version)
            .into_iter()
            .map(|version| version.to_string())
            .collect();
    }
    prune_unretained_release_dirs(&prepared.repo_dir, &state.retained).await?;
    if let Some(roster) = roster_step.pending_roster.as_ref() {
        let report = keys::pin_rotated_keys(&prepared.key_store, &config.name, roster)?;
        if !report.is_noop() {
            observer.info(&format!(
                "Registry '{}': trust roster updated ({} pinned, {} unpinned, {} masked)",
                config.name, report.pinned, report.unpinned, report.masked,
            ));
        }
    }

    state.last_commit = Some(new_commit.clone());
    state.selected_channel = match &prepared.tracking_mode {
        TrackingMode::Channel(channel) => Some(channel.clone()),
        _ => None,
    };
    state.default_channel = if prepared.implicit_default {
        state.selected_channel.clone()
    } else {
        None
    };
    if prepared.enforcing {
        state.last_roster_commit = Some(roster_step.roster_commit);
    }
    if record_successful_freshness {
        state.last_update = Some(chrono_now());
    }
    if let Some(verified_tuf) = verified_tuf {
        state.tuf_root_version = Some(verified_tuf.root_version);
        state.tuf_targets_version = Some(verified_tuf.targets_version);
        state.tuf_snapshot_version = Some(verified_tuf.snapshot_version);
        state.tuf_timestamp_version = Some(verified_tuf.timestamp_version);
    }

    prepared.verified_objects.persist().await;
    progress.finish();

    Ok(SyncResult {
        new_commit,
        packages_count: new_packages,
        packages_added: added,
        packages_updated: updated,
        packages_removed: removed,
    })
}

fn compute_package_delta(
    last_commit: Option<&str>,
    new_commit: &str,
    old_packages: usize,
    new_packages: usize,
) -> (usize, usize, usize) {
    if last_commit.is_none() {
        return (new_packages, 0, 0);
    }
    let added = new_packages.saturating_sub(old_packages);
    let removed = old_packages.saturating_sub(new_packages);
    let common = new_packages.min(old_packages);
    let updated = if last_commit == Some(new_commit) {
        0
    } else {
        common
    };
    (added, updated, removed)
}

pub(super) fn resolved_head_from_verified_release(
    resolved: verify::VerifiedRelease,
) -> ResolvedHead {
    ResolvedHead {
        release_tag: Some(resolved.semver.to_string()),
        commit: resolved.commit,
    }
}

#[cfg(test)]
mod tests;
