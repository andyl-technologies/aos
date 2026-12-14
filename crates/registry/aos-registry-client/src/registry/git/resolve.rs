//! Roster head fetching, channel/release resolution, signature verification,
//! and TUF metadata checks for native git registry synchronization.

use anyhow::{Context, Result, bail, ensure};
use aos_core::time::unix_now_secs;
use aos_transfer::progress::{TransferObserver, TransferProgress};

use crate::registry::{fetch, keys, tuf, verify};
use crate::types::{RegistryConfig, RegistryState, TrackingMode};

use super::channel_sync::{
    channel_refresh_error, channel_success_freshness_at, fetch_refs, resolve_channel_head,
    resolve_fetch_head, resolve_origin_head, resolve_ref_to_commit, tracking_mode_is_immutable_pin,
    uses_remote_head_roster,
};
use super::trust::{
    enforce_fast_forward, load_verified_roster, trusted_keys_from_roster,
    verified_release_tag_signer, verify_head_commit, verify_release_tag,
};
use super::{PreparedSync, ResolvedHead, SyncContinuity};

pub(super) struct VerifiedRosterStep {
    pub(super) pre_resolved_head: Option<ResolvedHead>,
    pub(super) roster_commit: String,
    pub(super) post_pin_trusted_keys: Vec<String>,
    pub(super) pending_roster: Option<keys::KeysToml>,
}

pub(super) struct VerifiedReleaseStep {
    pub(super) new_commit: String,
    pub(super) record_successful_freshness: bool,
    pub(super) release_trust: Option<crate::registry::ReleaseTrustReceipt>,
    pub(super) verified_tuf: Option<aos_registry_format::tuf::VerifiedMetadata>,
}

pub(super) async fn fetch_and_verify_roster(
    config: &RegistryConfig,
    prepared: &mut PreparedSync,
    state: &RegistryState,
    continuity: &SyncContinuity<'_>,
    progress: &TransferProgress,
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

pub(super) async fn resolve_and_verify_release(
    config: &RegistryConfig,
    prepared: &mut PreparedSync,
    roster_step: &VerifiedRosterStep,
    state: &mut RegistryState,
    continuity: &SyncContinuity<'_>,
    observer: &dyn TransferObserver,
    progress: &TransferProgress,
) -> Result<VerifiedReleaseStep> {
    let (resolved_head, record_successful_freshness) =
        resolve_selected_release_head(config, prepared, roster_step, state, progress).await?;
    let ResolvedHead {
        commit: new_commit,
        release_tag,
    } = resolved_head;

    if matches!(prepared.tracking_mode, TrackingMode::Channel(_)) {
        fetch_missing_channel_objects(prepared, state, observer, progress).await?;
    }

    progress.activity_phase("Verifying registry release");
    verify_selected_commit_and_continuity(prepared, roster_step, state, continuity, &new_commit)
        .await?;

    let release_trust = build_release_trust_receipt(
        config,
        prepared,
        roster_step,
        &new_commit,
        release_tag.as_deref(),
    )?;
    let verified_tuf = verify_release_tuf_metadata(
        config,
        prepared,
        roster_step,
        state,
        continuity,
        &new_commit,
    )?;

    Ok(VerifiedReleaseStep {
        new_commit,
        record_successful_freshness,
        release_trust,
        verified_tuf,
    })
}

async fn resolve_selected_release_head(
    config: &RegistryConfig,
    prepared: &PreparedSync,
    roster_step: &VerifiedRosterStep,
    state: &mut RegistryState,
    progress: &TransferProgress,
) -> Result<(ResolvedHead, bool)> {
    let TrackingMode::Channel(channel_name) = &prepared.tracking_mode else {
        let Some(resolved) = roster_step.pre_resolved_head.as_ref() else {
            bail!("internal error: non-channel tracking did not resolve before roster pinning");
        };
        return Ok((
            ResolvedHead {
                commit: resolved.commit.clone(),
                release_tag: resolved.release_tag.clone(),
            },
            true,
        ));
    };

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
            let record_successful_freshness = channel_success_freshness_at(
                config,
                state,
                prepared.previous_floor.as_deref(),
                &resolved.semver,
                unix_now_secs(),
            )?;
            Ok((
                resolved_head_from_verified_release(resolved),
                record_successful_freshness,
            ))
        }
        Err(err) => Err(channel_refresh_error(
            config,
            state,
            "resolving channel partition",
            err,
        )),
    }
}

async fn fetch_missing_channel_objects(
    prepared: &mut PreparedSync,
    state: &RegistryState,
    observer: &dyn TransferObserver,
    progress: &TransferProgress,
) -> Result<()> {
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
    Ok(())
}

async fn verify_selected_commit_and_continuity(
    prepared: &PreparedSync,
    roster_step: &VerifiedRosterStep,
    state: &RegistryState,
    continuity: &SyncContinuity<'_>,
    new_commit: &str,
) -> Result<()> {
    // Verify the selected release commit. When the selected commit is also the
    // roster commit, the pre-pin signature check above is the continuity check
    // that authorizes the roster update; otherwise releases are checked against
    // the freshly pinned roster.
    if prepared.enforcing {
        let selected_trusted_keys = if new_commit == roster_step.roster_commit {
            &prepared.trusted_keys
        } else {
            &roster_step.post_pin_trusted_keys
        };
        verify_head_commit(&prepared.repo_dir, new_commit, selected_trusted_keys)?;
    }

    // Enforce selected-release fast-forward and continuity anchors.
    if let Some(ref old_commit) = state.last_commit {
        enforce_fast_forward(&prepared.repo_dir, old_commit, new_commit).await?;
    }
    if let Some(anchor) = continuity.selected {
        enforce_fast_forward(&prepared.repo_dir, anchor, new_commit).await?;
    }
    if let Some(anchor) = continuity.exact_selected {
        ensure!(
            anchor == new_commit,
            "immutable image release changed its commit"
        );
    }
    Ok(())
}

fn build_release_trust_receipt(
    config: &RegistryConfig,
    prepared: &PreparedSync,
    roster_step: &VerifiedRosterStep,
    new_commit: &str,
    release_tag: Option<&str>,
) -> Result<Option<crate::registry::ReleaseTrustReceipt>> {
    if !prepared.enforcing {
        return Ok(None);
    }
    let Some(release_tag) = release_tag else {
        return Ok(None);
    };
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
    Ok(Some(crate::registry::ReleaseTrustReceipt {
        schema: "aos.registry-release-trust/v1".to_string(),
        registry: config.name.clone(),
        release_tag: release_tag.to_string(),
        commit: new_commit.to_string(),
        tag_signer_key,
    }))
}

fn verify_release_tuf_metadata(
    config: &RegistryConfig,
    prepared: &PreparedSync,
    roster_step: &VerifiedRosterStep,
    state: &mut RegistryState,
    continuity: &SyncContinuity<'_>,
    new_commit: &str,
) -> Result<Option<aos_registry_format::tuf::VerifiedMetadata>> {
    if !prepared.enforcing {
        return Ok(None);
    }
    let enforce_tuf_expiry = !tracking_mode_is_immutable_pin(&prepared.tracking_mode);
    tuf::verify_commit_metadata(&tuf::CommitMetadataVerification {
        repo_dir: &prepared.repo_dir,
        registry: &config.name,
        commit: new_commit,
        previous_commit: continuity
            .tuf_previous
            .or(prepared.previous_selected_commit.as_deref()),
        trusted_keys: &roster_step.post_pin_trusted_keys,
        state,
        now_secs: unix_now_secs(),
        enforce_expiry: enforce_tuf_expiry,
    })
}

pub(super) fn resolved_head_from_verified_release(
    resolved: verify::VerifiedRelease,
) -> ResolvedHead {
    ResolvedHead {
        release_tag: Some(resolved.semver.to_string()),
        commit: resolved.commit,
    }
}
