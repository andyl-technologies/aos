//! Signing-key retirement planning, release preservation checks, and channel re-signing.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::verify::parse_tag_object;
use aos_registry_client::security::{verify_payload_signature, verify_tag_signature};

use crate::registry::{channel, objectstore};
use crate::registry_ops::channels::{
    read_channel_partition_map, semver_tag_object_map, update_channel_frontier,
    write_channel_partition_tag,
};
use crate::registry_ops::git::{refresh_registry_object_store, tag_names};
use crate::registry_ops::provenance::{
    PACKAGE_PROVENANCE_TRANSPARENCY_LOG, read_package_provenance_transparency_log_state,
};
use crate::registry_ops::signing::resolve_producer_signing_key;
use crate::registry_ops::tags::release_tag_version;

use super::roster::{
    load_committed_roster, persist_committed_roster, resolve_roster_commit_key, retire_roster_key,
};

/// Inputs for a roster retirement and its signature refresh policy.
pub(super) struct RetirementOptions<'a> {
    pub(super) id: &'a str,
    pub(super) reason: Option<&'a str>,
    pub(super) vouched_by: &'a Option<String>,
    pub(super) no_commit: bool,
    pub(super) signing_key: Option<&'a str>,
    pub(super) signing_key_id: Option<&'a str>,
    pub(super) no_resign: bool,
}

/// Validate and persist a key retirement in the selected registry clone.
pub(super) fn retire_committed_key(
    config: &ApmConfig,
    dir: &Path,
    registry_name: &str,
    options: RetirementOptions<'_>,
    printer: &Printer,
) -> Result<()> {
    let RetirementOptions {
        id,
        reason,
        vouched_by,
        no_commit,
        signing_key,
        signing_key_id,
        no_resign,
    } = options;

    let mut roster = load_committed_roster(dir)?;
    let roster_before = roster.clone();
    let provenance_before_sequence = read_package_provenance_transparency_log_state(
        &dir.join(PACKAGE_PROVENANCE_TRANSPARENCY_LOG),
    )?
    .0;
    let vouching_id = retire_roster_key(
        &mut roster,
        id,
        reason,
        vouched_by,
        provenance_before_sequence,
    )?;

    // Check the post-retirement trust set before resolving private key
    // sources or writing the roster. Published identities cannot change
    // to compensate for revoked signatures.
    let survivors: Vec<String> = roster
        .active
        .iter()
        .map(|entry| entry.key.clone())
        .collect();
    let plan = plan_retirement_resign(dir, &survivors)?;
    if !no_resign {
        ensure_retirement_preserves_releases(&plan)?;
    }

    // The vouching survivor signs the retirement by default; the
    // key resolution runs against the pre-retire roster, where the
    // voucher is still active. Re-signing also needs this key, so
    // resolution failures abort before anything is modified.
    let signer = if no_commit && no_resign {
        None
    } else if signing_key.is_none() && signing_key_id.is_none() {
        Some(resolve_producer_signing_key(
            config,
            dir,
            registry_name,
            None,
            Some(&vouching_id),
        )?)
    } else {
        resolve_roster_commit_key(
            config,
            dir,
            registry_name,
            &roster_before,
            signing_key,
            signing_key_id,
        )?
    };

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would retire signing key '{id}' from registry '{registry_name}' \
             (vouched by '{vouching_id}')"
        ));
        if let Some(reason) = reason {
            printer.kv("Reason", reason);
        }
        // Show the signatures that retirement invalidates, including
        // immutable releases when explicitly revoking without re-signing.
        print_resign_plan(&plan, printer);
        if no_resign {
            printer.info("  --no-resign: affected releases and partitions would lose trust.");
        }
        printer.info("Dry run: the roster and every signature are unchanged.");
        return Ok(());
    }

    persist_committed_roster(
        dir,
        &roster,
        no_commit,
        &format!("registry: retire signing key {id}"),
        if no_commit {
            None
        } else {
            signer.as_ref().map(|k| k.path())
        },
    )?;
    if no_resign {
        print_resign_plan(&plan, printer);
    } else if let Some(vouch_key) = signer.as_ref().map(|k| k.path()) {
        execute_retirement_resign(dir, &plan, vouch_key, printer)?;
    }
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "keys_retire",
            "status": "retired",
            "registry": registry_name,
            "id": id,
            "reason": reason,
            "vouched_by": vouching_id,
            "committed": !no_commit,
            "resigned": !no_resign,
            "resign_plan": resign_plan_json(&plan),
        }));
        return Ok(());
    }
    printer.success(&format!(
        "Retired signing key '{id}' from registry '{registry_name}' (vouched by '{vouching_id}')."
    ));
    Ok(())
}

/// Signatures that lose trust after a key retirement.
///
/// Release tags cannot be rewritten. Their presence blocks automatic
/// retirement, while affected channel partitions can be re-signed against
/// unchanged release objects when every release retains trust.
pub(super) struct ResignPlan {
    pub(super) affected_releases: Vec<String>,
    pub(super) affected_partitions: Vec<(String, u8, semver::Version)>,
}

impl ResignPlan {
    pub(super) fn is_empty(&self) -> bool {
        self.affected_releases.is_empty() && self.affected_partitions.is_empty()
    }
}

/// Enumerate the tags clients resolve and check which no longer verify
/// against the surviving active keys.
///
/// Covers every SemVer release tag, including releases without channels, and
/// every channel partition payload under `.git/channels/`. A partition is also
/// affected when its referenced release no longer verifies, even if its own
/// signature remains trusted.
pub(super) fn plan_retirement_resign(dir: &Path, survivors: &[String]) -> Result<ResignPlan> {
    let release_tags = semver_tag_object_map(dir)?;
    let git_dir = objectstore::repo_git_dir(dir)?;
    let channels_dir = git_dir.join("channels");

    // (channel, bucket, version, payload signature fails against survivors)
    let mut partitions: Vec<(String, u8, semver::Version, bool)> = Vec::new();
    if channels_dir.exists() {
        let mut channel_names: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&channels_dir)
            .with_context(|| format!("reading {}", channels_dir.display()))?
        {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                channel_names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        channel_names.sort();
        for channel_name in channel_names {
            let channel_dir = channels_dir.join(&channel_name);
            for bucket in 0..=u8::MAX {
                let path = channel_dir.join(channel::bucket_hex(bucket));
                const MAX_CHANNEL_PARTITION_BYTES: usize = 1024 * 1024;
                let Some(payload) =
                    crate::fs_io::read_bounded_bytes_optional(&path, MAX_CHANNEL_PARTITION_BYTES)?
                else {
                    continue;
                };
                let tag = parse_tag_object(&String::from_utf8_lossy(&payload))
                    .with_context(|| format!("parsing channel partition {}", path.display()))?;
                let version = release_tags.get(&tag.object).ok_or_else(|| {
                    anyhow::anyhow!(
                        "channel partition {} points at unknown release tag object {}",
                        path.display(),
                        tag.object,
                    )
                })?;
                // Inspect the served bytes directly: retirement preflight must
                // not write objects before deciding whether it can proceed.
                let verified = verify_partition_signature(&payload, survivors)?;
                partitions.push((channel_name.clone(), bucket, version.clone(), !verified));
            }
        }
    }

    let names = tag_names(dir)?;
    let mut affected_releases = Vec::new();
    for name in &names {
        if release_tag_version(name).is_some() && !verify_tag_signature(dir, name, survivors)? {
            // Preserve the actual ref spelling: resolving a normalized alias
            // would inspect a different signed object or a nonexistent ref.
            affected_releases.push(name.to_owned());
        }
    }
    affected_releases.sort();

    let affected_partitions = partitions
        .into_iter()
        .filter(|(_, _, version, failing)| {
            *failing
                || affected_releases
                    .iter()
                    .any(|name| release_tag_version(name).as_ref() == Some(version))
        })
        .map(|(channel, bucket, version, _)| (channel, bucket, version))
        .collect();

    Ok(ResignPlan {
        affected_releases,
        affected_partitions,
    })
}

/// Verify a partition payload without inserting it into the object database.
pub(super) fn verify_partition_signature(payload: &[u8], survivors: &[String]) -> Result<bool> {
    let Ok(signed) = aos_registry_format::tag::parse_signed_tag(payload) else {
        return Ok(false);
    };
    for key in survivors {
        if verify_payload_signature(&signed.signed_payload, &signed.signature, key, "git")? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reject automatic retirement that would require rewriting release identity.
fn ensure_retirement_preserves_releases(plan: &ResignPlan) -> Result<()> {
    if !plan.affected_releases.is_empty() {
        let versions = plan
            .affected_releases
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "key retirement would invalidate immutable release tags ({versions}); \
             publish replacement releases with a surviving key, then use --no-resign \
             to explicitly revoke the key without rewriting released tag objects"
        );
    }
    Ok(())
}

/// Re-sign affected channel partitions with the vouching survivor's private key.
///
/// Release identities are checked before any mutation. Partitions continue to
/// reference the original release tag objects, and each touched channel's
/// branch head and object store are refreshed.
pub(super) fn execute_retirement_resign(
    dir: &Path,
    plan: &ResignPlan,
    vouch_key: &str,
    printer: &Printer,
) -> Result<()> {
    ensure_retirement_preserves_releases(plan)?;
    if plan.is_empty() {
        return Ok(());
    }

    let mut touched_channels: Vec<&str> = Vec::new();
    for (channel_name, bucket, version) in &plan.affected_partitions {
        write_channel_partition_tag(dir, channel_name, *bucket, version, vouch_key)?;
        if !touched_channels.contains(&channel_name.as_str()) {
            touched_channels.push(channel_name);
        }
    }
    for channel_name in touched_channels {
        let map = read_channel_partition_map(dir, channel_name)?;
        update_channel_frontier(dir, channel_name, &map)?;
        printer.info(&format!("Re-signed channel '{channel_name}' partitions."));
    }

    refresh_registry_object_store(dir)
        .context("refreshing dumb-HTTP object store after key-retirement re-sign")?;
    Ok(())
}

/// Print the re-sign plan for manual handling (`--no-resign`).
fn print_resign_plan(plan: &ResignPlan, printer: &Printer) {
    if plan.is_empty() {
        printer.info("No release or channel partition signatures would lose trust.");
        return;
    }
    printer.warning("Affected signatures after retirement:");
    for version in &plan.affected_releases {
        printer.plain(&format!("  immutable release tag {version} loses trust"));
    }
    for (channel, bucket, version) in &plan.affected_partitions {
        printer.plain(&format!(
            "  channel {channel} partition {} -> {version}",
            channel::bucket_hex(*bucket),
        ));
    }
}

fn resign_plan_json(plan: &ResignPlan) -> serde_json::Value {
    let partitions = plan
        .affected_partitions
        .iter()
        .map(|(channel, bucket, version)| {
            serde_json::json!({
                "channel": channel,
                "bucket": *bucket,
                "bucket_hex": channel::bucket_hex(*bucket),
                "version": version.to_string(),
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "release_tags": plan
            .affected_releases
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "channel_partitions": partitions,
    })
}
