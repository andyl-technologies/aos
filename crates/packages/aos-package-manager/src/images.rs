//! Signed system-image discovery through configured Git and HTTP registries.
//!
//! Discovery reuses the package registry synchronizer and its signature,
//! roster-continuity, and channel-rollback checks. Image queries keep a separate
//! cache so selecting a historical release never changes package tracking.
//! Trust continuity and rollout floors are shared across all image selectors
//! for the registry and checked against the configured package-sync state.
//!
//! The private `image-catalog-v1/<registry>/state.json` file has this shape:
//!
//! ```json
//! {"schema":1,"trust":{},"selections":{}}
//! ```

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::Printer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::download::resolve_mirror_chain;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{git, parse::parse_registry_all_platforms, state};
use aos_registry_format::consumer::{
    ImageTarget, RegistryConfig, RegistryState, SysrootImageEntry, TrackingMode,
};

/// Selects a signed image catalog without changing package registry tracking.
#[derive(Debug, Clone, Default)]
pub struct ImageSelection {
    /// Configured APM registry name.
    pub registry: String,
    /// Exact signed release tag, mutually exclusive with `channel`.
    pub release: Option<String>,
    /// Signed rollout channel, using the client's persisted partition and floor.
    pub channel: Option<String>,
    /// Optional sysroot package name.
    pub package: Option<String>,
    /// Optional architecture such as `x86_64` or `aarch64`.
    pub architecture: Option<String>,
    /// Optional disk encoding such as `raw` or `qcow2`.
    pub format: Option<String>,
    /// Optional end-user target such as `qemu-kvm`.
    pub target: Option<String>,
}

/// An image authenticated by the selected registry's signed metadata.
#[derive(Debug, Clone)]
pub struct VerifiedRegistryImage {
    /// Package that publishes this image.
    pub package: String,
    /// Exact commit whose signature and roster policy authenticated the image.
    pub registry_commit: String,
    /// Complete validated image and delivery identity from the signed catalog.
    pub image: SysrootImageEntry,
    /// Selected registry's committed and client-configured cache chain.
    pub cache_urls: Vec<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CatalogState {
    schema: u32,
    trust: RegistryState,
    #[serde(default)]
    tuf_commit: Option<String>,
    selections: BTreeMap<String, RegistryState>,
}

/// Lists authenticated image entries from a configured registry.
///
/// Uses the existing APM trust anchors, Git/HTTP synchronizer, and binary-cache
/// resolution. A failed refresh never falls back to stale extracted metadata.
/// Neither a Hub connection nor a Nix store import is required.
///
/// # Errors
///
/// Returns an error for unknown or disabled registries, unsigned configuration,
/// conflicting selectors, concurrent discovery, signature or rollback failures,
/// malformed catalogs, and cache/state I/O failures.
pub async fn list(
    config: &ApmConfig,
    selection: &ImageSelection,
    printer: &Printer,
) -> Result<Vec<VerifiedRegistryImage>> {
    let query = resolve_image_query(config, selection)?;
    let selector = selector_key(&query.tracking);
    let registry_state_path = config.registry_overlay_path(&query.registry.name);
    let _registry_transaction = state::RegistryStateLock::acquire(&registry_state_path)
        .await
        .with_context(|| format!("locking state for registry '{}'", query.registry.name))?;
    let configured_state =
        state::load_state(&registry_state_path)?.or_else(|| query.configured_state.cloned());

    let root = config
        .cache_path()
        .join("image-catalog-v1")
        .join(&query.registry.name);
    let _lock = open_catalog_lock(&root).await?;
    let state_path = root.join("state.json");
    let mut saved = read_state(&state_path)?;
    let immutable = git::tracking_mode_is_immutable_pin(&query.tracking);
    let (mut state, previous) = prepare_catalog_sync_state(
        &mut saved,
        configured_state.as_ref(),
        &selector,
        &query.tracking,
        &query.configured_tracking,
        immutable,
    )?;

    let cache_dir = root.join(&selector).join("cache");
    let registry_dir = root.join(&selector).join("registries");
    let trusted_keys_dirs = config.scope.trusted_keys_dirs();
    let sync_ctx = CatalogSyncContext {
        registry: query.registry,
        tracking: &query.tracking,
        configured_tracking: &query.configured_tracking,
        configured_state: configured_state.as_ref(),
        previous: &previous,
        saved: &saved,
        immutable,
    };
    let result = sync_catalog_registry(
        &sync_ctx,
        git::GitSyncDirectories {
            cache_dir: &cache_dir,
            registries_dir: &registry_dir,
            trusted_keys_dirs: &trusted_keys_dirs,
        },
        &mut state,
        printer,
    )
    .await?;

    persist_catalog_state(
        &state_path,
        &mut saved,
        selector,
        state,
        &result.new_commit,
        &query.tracking,
        immutable,
    )?;

    let cache_urls = resolve_mirror_chain(&registry_dir, query.registry);
    collect_matching_images(
        &cache_dir.join(&query.registry.name),
        &query.registry.name,
        selection,
        query.target,
        &result.new_commit,
        &cache_urls,
    )
}

struct ResolvedImageQuery<'a> {
    target: Option<ImageTarget>,
    registry: &'a RegistryConfig,
    configured_state: Option<&'a RegistryState>,
    configured_tracking: TrackingMode,
    tracking: TrackingMode,
}

fn resolve_image_query<'a>(
    config: &'a ApmConfig,
    selection: &ImageSelection,
) -> Result<ResolvedImageQuery<'a>> {
    ensure!(
        selection.release.is_none() || selection.channel.is_none(),
        "release and channel are mutually exclusive"
    );
    let target = selection
        .target
        .as_ref()
        .map(|target| {
            serde_json::from_value::<ImageTarget>(serde_json::Value::String(target.clone()))
        })
        .transpose()
        .context("unsupported image --target")?;
    let (registry, configured_state) =
        config.find_registry(&selection.registry).with_context(|| {
            format!(
                "registry '{}' is not configured; add it with `apm registry add`",
                selection.registry
            )
        })?;
    ensure!(registry.enabled, "registry '{}' is disabled", registry.name);
    ensure!(
        registry
            .signing
            .as_ref()
            .is_none_or(|signing| signing.required),
        "image discovery requires signed metadata; enable registry.signing.required for '{}'",
        registry.name
    );

    let configured_tracking = registry.tracking_mode()?;
    let tracking = if let Some(release) = &selection.release {
        semver::Version::parse(release)
            .context("--release must name a semantic-version release tag")?;
        TrackingMode::Tag(release.clone())
    } else if let Some(channel) = &selection.channel {
        aos_registry_format::consumer::validate_channel_name(channel)?;
        TrackingMode::Channel(channel.clone())
    } else {
        configured_tracking.clone()
    };

    Ok(ResolvedImageQuery {
        target,
        registry,
        configured_state: configured_state.as_ref(),
        configured_tracking,
        tracking,
    })
}

async fn open_catalog_lock(root: &Path) -> Result<aos_fs::FileLock> {
    tokio::fs::create_dir_all(root)
        .await
        .context("creating image catalog cache")?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join("lock"))
        .context("opening image catalog lock")?;
    aos_fs::FileLock::try_lock_exclusive(lock)
        .context("image catalog is busy; retry when the other registry query finishes")
}

fn prepare_catalog_sync_state(
    saved: &mut CatalogState,
    configured_state: Option<&RegistryState>,
    selector: &str,
    tracking: &TrackingMode,
    configured_tracking: &TrackingMode,
    immutable: bool,
) -> Result<(RegistryState, RegistryState)> {
    if let Some(configured) = configured_state
        && configured.tuf_root_version.is_some()
        && (saved.tuf_commit.is_none()
            || configured.tuf_root_version > saved.trust.tuf_root_version)
    {
        saved.tuf_commit = configured.last_commit.clone();
    }
    merge_configured_state(&mut saved.trust, configured_state)?;
    let previous = saved
        .selections
        .get(selector)
        .cloned()
        .or_else(|| {
            (tracking == configured_tracking)
                .then(|| configured_state.cloned())
                .flatten()
        })
        .unwrap_or_default();
    let mut state = saved.trust.clone();
    state.last_commit = previous.last_commit.clone();
    if immutable {
        // A deliberately selected archive has its own frozen TUF envelope.
        // Registry-wide roster checks still authorize its signers today; an
        // archive cannot lower live/channel TUF floors or renew freshness.
        copy_tuf_versions(&mut state, &previous);
    }
    Ok((state, previous))
}

struct CatalogSyncContext<'a> {
    registry: &'a RegistryConfig,
    tracking: &'a TrackingMode,
    configured_tracking: &'a TrackingMode,
    configured_state: Option<&'a RegistryState>,
    previous: &'a RegistryState,
    saved: &'a CatalogState,
    immutable: bool,
}

async fn sync_catalog_registry(
    context: &CatalogSyncContext<'_>,
    directories: git::GitSyncDirectories<'_>,
    state: &mut RegistryState,
    printer: &Printer,
) -> Result<aos_registry_client::sync::SyncResult> {
    let configured_roster = context.configured_state.and_then(|state| {
        state
            .last_roster_commit
            .as_deref()
            .or(state.last_commit.as_deref())
    });
    let configured_selected = if context.tracking == context.configured_tracking {
        context
            .configured_state
            .and_then(|state| state.last_commit.as_deref())
    } else {
        None
    };
    git::sync_git_with_continuity(
        context.registry,
        context.tracking,
        directories,
        state,
        printer,
        git::SyncContinuity {
            roster: configured_roster,
            selected: configured_selected,
            exact_selected: context
                .immutable
                .then_some(context.previous.last_commit.as_deref())
                .flatten(),
            tuf_previous: if context.immutable {
                None
            } else {
                context.saved.tuf_commit.as_deref()
            },
        },
    )
    .await
}

fn persist_catalog_state(
    state_path: &Path,
    saved: &mut CatalogState,
    selector: String,
    state: RegistryState,
    new_commit: &str,
    tracking: &TrackingMode,
    immutable: bool,
) -> Result<()> {
    saved.selections.insert(selector, state.clone());
    let previous_trust = saved.trust.clone();
    saved.trust = state.clone();
    saved.trust.last_commit = None;
    if immutable {
        copy_tuf_versions(&mut saved.trust, &previous_trust);
    } else if state.tuf_root_version.is_some() {
        saved.tuf_commit = Some(new_commit.to_owned());
    }
    if !matches!(tracking, TrackingMode::Channel(_)) {
        saved.trust.last_update = previous_trust.last_update;
    }
    write_state(state_path, saved)
}

fn collect_matching_images(
    registry_cache_dir: &Path,
    registry_name: &str,
    selection: &ImageSelection,
    target: Option<ImageTarget>,
    registry_commit: &str,
    cache_urls: &[String],
) -> Result<Vec<VerifiedRegistryImage>> {
    let receipt = aos_registry_client::registry::load_release_trust_receipt(
        registry_cache_dir,
        registry_name,
    )?;
    let selected_release = receipt.as_ref().map(|receipt| receipt.release_tag.as_str());
    let mut images = Vec::new();
    for package in parse_registry_all_platforms(registry_cache_dir)? {
        if !package.sysroot
            || selection
                .package
                .as_ref()
                .is_some_and(|name| name != &package.name)
        {
            continue;
        }
        for image in package.images {
            if image.delivery.is_store_only() {
                continue;
            }
            if selected_release.is_some_and(|release| release != image.delivery.release)
                || selection
                    .architecture
                    .as_ref()
                    .is_some_and(|architecture| architecture != &image.delivery.architecture)
                || selection
                    .format
                    .as_ref()
                    .is_some_and(|format| format != &image.format)
                || target.is_some_and(|target| !image.delivery.compatible_targets.contains(&target))
            {
                continue;
            }
            images.push(VerifiedRegistryImage {
                package: package.name.clone(),
                registry_commit: registry_commit.to_owned(),
                image,
                cache_urls: cache_urls.to_vec(),
            });
        }
    }
    images.sort_by(|left, right| {
        (
            &left.package,
            &left.image.delivery.release,
            &left.image.delivery.platform,
            &left.image.format,
        )
            .cmp(&(
                &right.package,
                &right.image.delivery.release,
                &right.image.delivery.platform,
                &right.image.format,
            ))
    });
    Ok(images)
}

fn read_state(path: &Path) -> Result<CatalogState> {
    const MAX_CATALOG_STATE_BYTES: usize = 4 * 1024 * 1024;
    let Some(bytes) = aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_CATALOG_STATE_BYTES),
    )
    .context("reading image trust state")?
    else {
        return Ok(CatalogState {
            schema: 1,
            ..Default::default()
        });
    };
    let state: CatalogState =
        serde_json::from_slice(&bytes).context("reading image trust state")?;
    ensure!(state.schema == 1, "unsupported image trust state schema");
    Ok(state)
}

fn write_state(path: &Path, state: &CatalogState) -> Result<()> {
    let bytes = serde_json::to_vec(state)?;
    aos_fs::write_atomic(path, &bytes, aos_fs::AtomicWriteOptions::new())
        .context("persisting image trust state")
}

/// Preserves the stricter counters while leaving exact release selection local.
fn merge_configured_state(
    state: &mut RegistryState,
    configured: Option<&RegistryState>,
) -> Result<()> {
    let Some(configured) = configured else {
        return Ok(());
    };
    if state.last_roster_commit.is_none() {
        state.last_roster_commit = configured
            .last_roster_commit
            .clone()
            .or_else(|| configured.last_commit.clone());
    }
    if let Some(floor) = &configured.floor {
        let configured_floor =
            semver::Version::parse(floor).context("configured registry floor is invalid")?;
        let current_floor = state
            .floor
            .as_deref()
            .map(semver::Version::parse)
            .transpose()
            .context("image registry floor is invalid")?;
        match current_floor {
            None => {
                state.floor = Some(floor.clone());
                state.last_update = configured.last_update.clone();
            }
            Some(current) if configured_floor > current => {
                state.floor = Some(floor.clone());
                state.last_update = configured.last_update.clone();
            }
            Some(current) if configured_floor == current => {
                // The first accepted observation starts the freeze window;
                // another consumer must not renew it for an unchanged floor.
                state.last_update = match (&state.last_update, &configured.last_update) {
                    (Some(left), Some(right)) => Some(left.min(right).clone()),
                    (Some(value), None) | (None, Some(value)) => Some(value.clone()),
                    (None, None) => None,
                };
            }
            Some(_) => {}
        }
    }
    state.bucket = configured.bucket.or(state.bucket);
    state.retained.extend(configured.retained.iter().cloned());
    state.retained.sort();
    state.retained.dedup();
    state.tuf_root_version = state.tuf_root_version.max(configured.tuf_root_version);
    state.tuf_targets_version = state
        .tuf_targets_version
        .max(configured.tuf_targets_version);
    state.tuf_snapshot_version = state
        .tuf_snapshot_version
        .max(configured.tuf_snapshot_version);
    state.tuf_timestamp_version = state
        .tuf_timestamp_version
        .max(configured.tuf_timestamp_version);
    Ok(())
}

/// Copies counters without changing roster, release, or rollout state.
fn copy_tuf_versions(state: &mut RegistryState, source: &RegistryState) {
    state.tuf_root_version = source.tuf_root_version;
    state.tuf_targets_version = source.tuf_targets_version;
    state.tuf_snapshot_version = source.tuf_snapshot_version;
    state.tuf_timestamp_version = source.tuf_timestamp_version;
}

/// Uses the full selector identity; Display intentionally abbreviates commits.
fn selector_key(tracking: &TrackingMode) -> String {
    let (kind, value) = match tracking {
        TrackingMode::Commit(value) => ("commit", value.clone()),
        TrackingMode::Branch(value) => ("branch", value.clone()),
        TrackingMode::Channel(value) => ("channel", value.clone()),
        TrackingMode::Tag(value) => ("tag", value.clone()),
        TrackingMode::Version(value) => ("version", value.to_string()),
        TrackingMode::Default => ("default", String::new()),
    };
    let mut digest = Sha256::new();
    digest.update(kind.as_bytes());
    digest.update([0]);
    digest.update(value.as_bytes());
    format!("{:x}", digest.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_commit_identity_and_tracking_kind_partition_selection_state() {
        let prefix = "a".repeat(12);
        let first = TrackingMode::Commit(format!("{prefix}{}", "1".repeat(52)));
        let second = TrackingMode::Commit(format!("{prefix}{}", "2".repeat(52)));
        assert_eq!(first.to_string(), second.to_string());
        assert_ne!(selector_key(&first), selector_key(&second));
        assert_ne!(
            selector_key(&TrackingMode::Tag("stable".into())),
            selector_key(&TrackingMode::Channel("stable".into()))
        );
    }

    #[test]
    fn configured_channel_floor_retains_its_original_freshness_observation() {
        let configured = RegistryState {
            floor: Some("2.0.0".into()),
            last_update: Some("2026-09-01T00:00:00Z".into()),
            bucket: Some(17),
            tuf_targets_version: Some(2),
            ..Default::default()
        };
        let mut image = RegistryState::default();
        merge_configured_state(&mut image, Some(&configured)).expect("initial consumer state");
        assert_eq!(image.floor, configured.floor);
        assert_eq!(image.last_update, configured.last_update);
        assert_eq!(image.bucket, Some(17));
        image.last_update = Some("2026-09-02T00:00:00Z".into());
        image.tuf_targets_version = Some(3);
        merge_configured_state(&mut image, Some(&configured)).expect("merge existing consumer");
        assert_eq!(
            image.last_update, configured.last_update,
            "unchanged floor cannot renew freshness"
        );
        assert_eq!(image.tuf_targets_version, Some(3));
    }
}
