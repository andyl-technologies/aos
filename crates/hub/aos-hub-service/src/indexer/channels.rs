//! Incremental channel refresh, channel partition resolution, and cache layout parsing.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use aos_hub_db::db::{ChannelSummary, Database, RegistryRecord, ReleaseRow};
use aos_registry_format::manifest::RegistryRootConfig;
use aos_registry_format::refs::Refs;
use aos_registry_format::sshsig;
use aos_registry_format::tag::{SignedTag, parse_signed_tag, verify_signed_tag};
use aos_registry_format::tagobject::{TagTarget, verify_name_binding};

use crate::fetch::SurfaceFetch;

use super::{CHANNEL_FETCH_CONCURRENCY, IndexOutcome, MAX_BRANCHES, MAX_RELEASE_TAGS};

/// Extract the commit message body from a commit's signed payload.
///
/// The payload is `headers\n\nmessage`; the message is everything after the
/// first blank line.
pub(super) fn commit_message(signed_payload: &[u8]) -> String {
    let text = String::from_utf8_lossy(signed_payload);
    match text.split_once("\n\n") {
        Some((_headers, message)) => message.to_string(),
        None => String::new(),
    }
}

/// Refreshes signed partitions only when the selected released catalog is unchanged.
pub(super) async fn index_incremental(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    refs: &Refs,
    default_channel: Option<&str>,
    indexed_placement_id: Option<i64>,
) -> Result<Option<IndexOutcome>> {
    let Some(previous_selection) = db.public_catalog_head(registry.id).await? else {
        return Ok(None);
    };
    let mut trusted = registry.trust_keys.clone();
    let typed_publication = append_signing_usage_key(
        db,
        &mut trusted,
        &registry.stable_id,
        "registry_publication",
    )
    .await?;
    for (_id, key, status) in db.list_roster(registry.id).await? {
        if status == "active" && !key.is_empty() && !trusted.contains(&key) {
            trusted.push(key);
        }
    }
    let releases = db.list_releases(registry.id).await?;
    let tag_to_semver = releases
        .iter()
        .map(|release| (release.tag_oid.clone(), release.semver.clone()))
        .collect();
    let channels = resolve_channels(
        db,
        fetch,
        registry,
        &complete_channel_names(refs, &releases)?,
        &trusted,
        typed_publication,
        &tag_to_semver,
        &std::collections::BTreeSet::new(),
    )
    .await?;
    let selected = default_catalog_release(default_channel, &channels, &releases);
    let selection = (
        selected.map(|release| release.commit_oid.clone()),
        selected.map(|release| release.semver.clone()),
    );
    if selection != previous_selection {
        return Ok(None);
    }
    db.update_channels_from_placement(registry.id, &channels, indexed_placement_id)
        .await?;
    let commit = db
        .index_status(registry.id)
        .await?
        .and_then(|status| status.last_indexed_commit)
        .unwrap_or_default();
    Ok(Some(IndexOutcome {
        commit,
        packages: db.list_packages(registry.id).await?.len(),
        releases: releases.len(),
        channels: channels.len(),
        incremental: true,
        pending: false,
    }))
}

/// Returns only frontier branches whose commit belongs to a verified release.
pub(super) fn complete_channel_names(refs: &Refs, releases: &[ReleaseRow]) -> Result<Vec<String>> {
    validate_ref_cardinality(refs)?;
    let released_commits = releases
        .iter()
        .map(|release| release.commit_oid.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    Ok(refs
        .branches
        .iter()
        .filter(|(_, oid)| released_commits.contains(oid.to_hex().as_str()))
        .map(|(name, _)| name.clone())
        .collect())
}

/// Selects the aggregate browse frontier of HEAD's verified channel.
///
/// Consumers keep their deterministic partition assignment. The public
/// aggregate uses the highest authenticated partition target and never falls
/// back to a newer authoring commit or an unrelated release tag.
pub(super) fn default_catalog_release<'a>(
    default_channel: Option<&str>,
    channels: &[ChannelSummary],
    releases: &'a [ReleaseRow],
) -> Option<&'a ReleaseRow> {
    let frontier = channels
        .iter()
        .find(|channel| Some(channel.name.as_str()) == default_channel)?
        .frontier
        .as_deref()?;
    releases.iter().find(|release| release.semver == frontier)
}

/// Rejects ref advertisements that cannot be indexed completely.
pub(super) fn validate_ref_cardinality(refs: &Refs) -> Result<()> {
    if refs.tags.len() > MAX_RELEASE_TAGS {
        bail!(
            "registry advertises {} release tags; complete indexing limit is {}",
            refs.tags.len(),
            MAX_RELEASE_TAGS
        );
    }
    if refs.branches.len() > MAX_BRANCHES {
        bail!(
            "registry advertises {} channels; complete indexing limit is {}",
            refs.branches.len(),
            MAX_BRANCHES
        );
    }
    Ok(())
}

/// Resolve channels by probing and verifying all 256 partitions each.
///
/// `tag_to_semver` maps release tag oids (hex) to their semver, so a
/// partition targeting an unknown tag object fails loudly.
pub(super) async fn append_signing_usage_key(
    db: &Database,
    trusted: &mut Vec<String>,
    consumer_stable_id: &str,
    purpose: &str,
) -> Result<bool> {
    let Some(key) = db
        .active_signing_key_for_usage(consumer_stable_id, purpose)
        .await?
    else {
        return Ok(false);
    };
    let key_name = key.name.clone();
    let key = aos_crypto::ed25519::parse_verifying_key_base64_unpadded(&key.public_key)
        .context("typed signing usage public key is not valid Ed25519")?;
    let line = sshsig::trusted_key_line(&key_name, &key);
    if !trusted.contains(&line) {
        trusted.push(line);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_channels(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    branch_names: &[String],
    trusted: &[String],
    require_publication_signatures: bool,
    tag_to_semver: &BTreeMap<String, String>,
    image_release_tag_oids: &std::collections::BTreeSet<String>,
) -> Result<Vec<ChannelSummary>> {
    let mut channels = Vec::new();
    for channel_name in branch_names {
        let mut channel_trusted = trusted.to_vec();
        let mut image_channel_trusted = registry.trust_keys.clone();
        let consumer_stable_id = format!("channel:{}:{channel_name}", registry.stable_id);
        let channel_usage = append_signing_usage_key(
            db,
            &mut channel_trusted,
            &consumer_stable_id,
            "channel_frontier",
        )
        .await?;
        let _ = append_signing_usage_key(
            db,
            &mut image_channel_trusted,
            &consumer_stable_id,
            "channel_frontier",
        )
        .await?;
        let buckets = (0u16..=255).collect::<Vec<_>>();
        let mut resolved = Vec::with_capacity(buckets.len());
        for batch in buckets.chunks(CHANNEL_FETCH_CONCURRENCY) {
            let paths = batch
                .iter()
                .map(|bucket| format!("channels/{channel_name}/{bucket:02x}"))
                .collect::<Vec<_>>();
            let payloads = fetch.fetch_metadata_batch(&paths).await?;
            anyhow::ensure!(
                payloads.len() == batch.len(),
                "channel metadata batch returned an incomplete observation set"
            );

            for ((bucket, path), payload) in batch.iter().copied().zip(paths).zip(payloads) {
                let Some(payload) = payload else {
                    resolved.push((bucket, None));
                    continue;
                };
                let lenient = lenient_tag(&payload, channel_name)?;
                let signed = if registry.require_signatures
                    || require_publication_signatures
                    || channel_usage
                    || image_release_tag_oids.contains(&lenient.tag.object)
                {
                    let trusted = if registry.require_signatures || require_publication_signatures {
                        channel_trusted.as_slice()
                    } else {
                        // Image-bearing channels remain rooted in the configured
                        // catalog anchors plus their exact typed channel usage.
                        image_channel_trusted.as_slice()
                    };
                    verify_signed_tag(&payload, channel_name, trusted)
                        .with_context(|| format!("signed image channel partition {path}"))?
                } else {
                    lenient
                };
                if signed.tag.target_type != TagTarget::Tag {
                    bail!("partition {path} does not target a tag object");
                }
                let semver_str = tag_to_semver.get(&signed.tag.object).with_context(|| {
                    format!(
                        "partition {path} targets unknown tag object {}",
                        signed.tag.object
                    )
                })?;
                resolved.push((bucket, Some(semver_str.clone())));
            }
        }

        let mut partitions: Vec<Option<String>> = vec![None; 256];
        let mut frontier: Option<semver::Version> = None;
        let mut present = false;
        for (bucket, semver_str) in resolved {
            let Some(semver_str) = semver_str else {
                continue;
            };
            present = true;
            partitions[bucket as usize] = Some(semver_str.clone());
            if let Ok(version) = semver::Version::parse(&semver_str)
                && frontier.as_ref().is_none_or(|f| version > *f)
            {
                frontier = Some(version);
            }
        }
        if present {
            channels.push(ChannelSummary {
                name: channel_name.clone(),
                frontier: frontier.map(|v| v.to_string()),
                partitions,
            });
        }
    }
    Ok(channels)
}

/// Probe the per-release `objects/info/packs` listing for pack presence.
///
/// Per `docs/engineering/registry/http-layout.md`, release
/// `X.Y.Z[-pre][+build]` lives under `releases/<X>/<Y>/<Z[-pre][+build]>/` and
/// its full packs are listed in `objects/info/packs` inside it.
pub(super) async fn probe_pack_presence(
    fetch: &dyn SurfaceFetch,
    semver_str: &str,
) -> Result<bool> {
    let mut parts = semver_str.splitn(3, '.');
    let (Some(major), Some(minor), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(false);
    };
    let path = format!("releases/{major}/{minor}/{rest}/objects/info/packs");
    Ok(fetch.fetch(&path).await?.is_some())
}

/// Resolve a registry's committed `[caches]` cache stack into the flattened
/// priority union and the optional stored cache-stack JSON.
///
/// The unified `[caches]` value is the single source of truth: its flattened
/// `(url, priority)` entries always contribute. When `[caches]` is in stack
/// form (a bare endpoint or a `kind`/`members` node), the parsed stack is also
/// serialized to JSON for [`Database::registry_cache_stack`] so coverage
/// validation can recover its mirror groups. A malformed `[caches]` stack
/// flattens to an empty list (logged here), so an authoring mistake never
/// strands a registry's index.
pub(super) fn resolve_cache_layout(
    registry: &RegistryRecord,
    root: &RegistryRootConfig,
) -> (Vec<(String, u32)>, Option<String>) {
    use std::collections::BTreeMap;

    // Flatten the unified [caches] value, keeping the highest priority per URL.
    let mut by_url: BTreeMap<String, u32> = BTreeMap::new();
    for cache in root.cache_entries() {
        by_url
            .entry(cache.url)
            .and_modify(|p| *p = (*p).max(cache.priority))
            .or_insert(cache.priority);
    }
    if root.caches.is_some() && by_url.is_empty() {
        tracing::warn!(
            slug = %registry.slug,
            "ignoring malformed committed [caches] stack; advertising no caches"
        );
    }

    // Persist the parsed stack JSON when [caches] is in stack form.
    let cache_stack_json = match root.cache_stack() {
        Some(node) => match node.to_json() {
            Ok(json) => Some(json),
            Err(err) => {
                tracing::warn!(
                    slug = %registry.slug,
                    error = %format!("{err:#}"),
                    "serializing committed [caches] stack; storing flat caches only"
                );
                None
            }
        },
        None => None,
    };

    // Highest priority first, ties broken by URL for determinism.
    let mut caches: Vec<(String, u32)> = by_url.into_iter().collect();
    caches.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    (caches, cache_stack_json)
}

/// Parse a tag payload without verification (`require_signatures = false`),
/// still enforcing name binding so even unverified display stays
/// path-consistent.
pub(super) fn lenient_tag(payload: &[u8], expected_name: &str) -> Result<SignedTag> {
    let signed = parse_signed_tag(payload)?;
    verify_name_binding(&signed.tag, expected_name)?;
    Ok(signed)
}

/// Extract the signer's base64 key from an armored signature, when parseable.
pub(super) fn sshsig_signer(armored: &str) -> Option<String> {
    sshsig::parse_armored(armored)
        .ok()
        .map(|s| s.public_key_base64())
}
