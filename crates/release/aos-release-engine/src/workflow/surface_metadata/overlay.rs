//! Surface composition, immutable overlay staging, and timestamp publication.
//!
//! Builds the complete composed registry surface, extracts the immutable
//! overlay (everything except `tuf/timestamp.json`), and performs the final
//! compare-and-swap timestamp publication step.

use std::fs;
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_release_coordinator::surface_layout;
use aos_release_format::plan::{PlannedDestination, ReleasePlan};
use aos_release_format::tuf::TufRole;

use super::super::super::{capture, compose_surface, timestamp, verify};
use super::super::keys;
use super::super::planner::format_time;
use super::super::steps::Driver;
use super::super::workdir;
use super::{
    MetadataFiles, TIMESTAMP_PATH, create_parent, parse_timestamp, previous_version, require_tuf,
};
use crate::options::{
    ReleaseComposeSurfaceArgs, ReleaseTimestampCommand, ReleaseTimestampPublishArgs,
};

impl Driver<'_> {
    /// Composes the complete surface and the immutable overlay `step publish` uploads.
    pub(in super::super) fn compose_surface(&self, destination: &PlannedDestination) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(config)?;
        let composed = work.composed_surface(name);

        if !composed.exists() {
            let refreshed = work.refreshed_timestamp(name);
            let previous_version = previous_version(&refreshed)?;
            let metadata = MetadataFiles::find(&work.tuf_metadata(name), &session.plan)?;

            // The composed surface is the complete registry surface `step
            // timestamp publish` needs: the projected bundle plus metadata.
            // Compose directly from the single verified bundle capture so we
            // never re-hash or copy the full bundle across tempdirs.
            let trusted_keys = keys::trusted(config)?;
            let bundle = verify::verified_bundle(&work.bundle(), &trusted_keys)?;
            let layout =
                surface_layout::plan_surface_layout(&work.bundle(), &bundle.manifest.payload)?;
            let requires_staging = session.plan.destination_requires_staging(destination)?;
            compose_surface::compose_from_verified(
                &ReleaseComposeSurfaceArgs {
                    to: name.to_owned(),
                    release_record: requires_staging.then(|| work.release_record(name)),
                    plan: work.plan(),
                    bundle: work.bundle(),
                    manifest_keys: trusted_keys,
                    base_surface: work.bundle(),
                    root: metadata.root,
                    previous_root: None,
                    targets: metadata.targets,
                    delegated: metadata.delegated,
                    snapshot: metadata.snapshot,
                    timestamp: refreshed,
                    trusted_root_keys: trust.trusted_root_keys.clone(),
                    trusted_root_threshold: trust.trusted_root_threshold,
                    previous_timestamp_version: previous_version,
                    now: format_time(SystemTime::now()),
                    output: composed.clone(),
                },
                &bundle,
                &layout,
                self.printer,
            )?;
        }

        let overlay = work.surface_overlay(name);
        if !overlay.exists() {
            write_overlay(&composed, &overlay, &session.plan)?;
        }
        Ok(())
    }

    /// Replaces the surface's timestamp with the attempt's signed timestamp.
    ///
    /// Before attempting publication, inspects the surface's live served
    /// timestamp:
    /// - If the surface already serves the exact local timestamp, `step
    ///   timestamp publish` verifies read-back and records evidence idempotently.
    /// - If another renewal or release moved the surface's timestamp past our
    ///   expected predecessor, automatically retires the stale local attempt
    ///   so the next `advance` iteration signs and publishes its successor
    ///   without manual directory surgery.
    pub(in super::super) async fn publish_timestamp(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let session = self.session;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(&session.config)?;
        let refreshed = work.refreshed_timestamp(name);
        let expected_previous = previous_version(&refreshed)?;
        let local_bytes = capture::control_file(&refreshed, "refreshed TUF timestamp")?;

        let served = self.served_tuf(destination, false).await?;
        match classify_served_timestamp(
            served.timestamp.as_deref(),
            &local_bytes,
            expected_previous,
        )? {
            ServedTimestampState::ReadyToPublish | ServedTimestampState::AlreadyLive => {}
            ServedTimestampState::Superseded { served_version } => {
                self.printer.info(&format!(
                    "Surface {} timestamp is now version {served_version} (expected {expected_previous}); \
                     automatically retiring stale timestamp attempt to sign its successor",
                    destination.name
                ));
                self.retire_timestamp(destination)?;
                return Ok(());
            }
        }

        let metadata = MetadataFiles::find(&work.tuf_metadata(name), &session.plan)?;
        timestamp::run(
            &ReleaseTimestampCommand::Publish(ReleaseTimestampPublishArgs {
                to: name.to_owned(),
                plan: work.plan(),
                root: metadata.root,
                snapshot: metadata.snapshot,
                previous_version: expected_previous,
                timestamp: refreshed,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                registry_surface: work.composed_surface(name),
                hub: session.hub.clone(),
                token: None,
                config: Some(session.config_path.clone()),
                output: work.timestamp_publication(name),
                direct_upload: crate::options::ReleaseDirectUploadArgs::from_options(
                    &session.direct_upload,
                ),
            }),
            self.printer,
        )
        .await
    }
}

/// Relationship between a surface's live served timestamp and our local attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServedTimestampState {
    /// Live surface sits at `expected_previous` (or absent for version 1); proceed.
    ReadyToPublish,
    /// Live surface already serves the exact bytes of our signed timestamp.
    AlreadyLive,
    /// Live surface moved to a different version; retire the local attempt.
    Superseded { served_version: u64 },
}

fn classify_served_timestamp(
    served_bytes: Option<&[u8]>,
    local_bytes: &[u8],
    expected_previous: u64,
) -> Result<ServedTimestampState> {
    match served_bytes {
        None if expected_previous == 0 => Ok(ServedTimestampState::ReadyToPublish),
        None => Ok(ServedTimestampState::Superseded { served_version: 0 }),
        Some(bytes) if bytes == local_bytes => Ok(ServedTimestampState::AlreadyLive),
        Some(bytes) => {
            let served_version = parse_timestamp(bytes, "served TUF timestamp")?
                .signed
                .version;
            if served_version == expected_previous {
                Ok(ServedTimestampState::ReadyToPublish)
            } else {
                Ok(ServedTimestampState::Superseded { served_version })
            }
        }
    }
}

/// Copies the immutable publication files of a composed surface into `overlay`.
///
/// The overlay holds the TUF metadata except the mutable timestamp, the
/// release manifest at its delegated path, and the release record when one
/// was composed. It is built privately and exposed with a no-replace rename.
fn write_overlay(composed: &Path, overlay: &Path, plan: &ReleasePlan) -> Result<()> {
    let parent = overlay.parent().context("overlay path has no parent")?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-overlay-")
        .tempdir_in(parent)?;
    let staged = temporary.path().join("overlay");

    let tuf = composed.join("tuf");
    for entry in fs::read_dir(&tuf).with_context(|| format!("reading {}", tuf.display()))? {
        let entry = entry?;
        let relative = Path::new("tuf").join(entry.file_name());
        if relative == Path::new(TIMESTAMP_PATH) {
            continue;
        }
        copy_regular(composed, &staged, &relative)?;
    }
    let prefix = format!(
        "releases/{}/{}",
        TufRole::for_release(plan.release_class).as_str(),
        plan.version
    );
    copy_regular(
        composed,
        &staged,
        Path::new(&format!("{prefix}/release-manifest.json")),
    )?;
    let record = aos_release_format::record::record_path(plan.release_class, &plan.version);
    if composed.join(&record).exists() {
        copy_regular(composed, &staged, Path::new(&record))?;
    }

    workdir::rename_noreplace(&staged, overlay)
}

/// Copies one regular file at `relative` from `source` to `destination`.
fn copy_regular(source: &Path, destination: &Path, relative: &Path) -> Result<()> {
    let from = source.join(relative);
    if !fs::symlink_metadata(&from)
        .with_context(|| format!("reading {}", from.display()))?
        .is_file()
    {
        bail!(
            "composed surface object {} is not a regular file",
            relative.display()
        );
    }
    let to = destination.join(relative);
    create_parent(&to)?;
    fs::copy(&from, &to).with_context(|| format!("copying {}", relative.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use aos_release_format::canonical;
    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::registry::EXPERIMENTAL_REGISTRY;
    use aos_release_format::tuf::{
        RootMetadataV1, TUF_ROOT_V1, TUF_SPEC_VERSION, TufEnvelopeV1, canonical_targets_metadata,
        delegated_release_metadata, immutable_snapshot_metadata, timestamp_metadata,
    };

    use super::*;

    fn timestamp_bytes(version: u64, issued_at: &str) -> Result<Vec<u8>> {
        let root = TufEnvelopeV1 {
            signed: RootMetadataV1 {
                schema_version: TUF_ROOT_V1.to_owned(),
                spec_version: TUF_SPEC_VERSION.to_owned(),
                registry: EXPERIMENTAL_REGISTRY.to_owned(),
                version: 1,
                expires: "2030-01-01T00:00:00Z".to_owned(),
                consistent_snapshot: true,
                keys: Vec::new(),
                roles: Vec::new(),
            },
            signatures: Vec::new(),
        };
        let targets = TufEnvelopeV1 {
            signed: canonical_targets_metadata(
                EXPERIMENTAL_REGISTRY,
                1,
                "2030-01-01T00:00:00Z".to_owned(),
            )?,
            signatures: Vec::new(),
        };
        let delegated = TufEnvelopeV1 {
            signed: delegated_release_metadata(
                EXPERIMENTAL_REGISTRY,
                1,
                "2030-01-01T00:00:00Z".to_owned(),
                aos_release_format::tuf::TufReleaseTargetV1 {
                    path: "releases/edge/2026.9.0/release-manifest.json".to_owned(),
                    release_id: "release-2026.9.0".to_owned(),
                    release_class: aos_release_format::plan::ReleaseClass::Edge,
                    manifest_digest: Sha256Digest::of_bytes(b"manifest"),
                    length: 10,
                    record: None,
                },
            )?,
            signatures: Vec::new(),
        };
        let snapshot = TufEnvelopeV1 {
            signed: immutable_snapshot_metadata(
                EXPERIMENTAL_REGISTRY,
                1,
                "2030-01-01T00:00:00Z".to_owned(),
                &root,
                &targets,
                &delegated,
            )?,
            signatures: Vec::new(),
        };
        let timestamp = TufEnvelopeV1 {
            signed: timestamp_metadata(
                EXPERIMENTAL_REGISTRY,
                version,
                issued_at.to_owned(),
                "2029-12-31T00:00:00Z".to_owned(),
                &snapshot,
            )?,
            signatures: Vec::new(),
        };
        canonical::to_vec(&timestamp)
    }

    #[test]
    fn classify_served_timestamp_detects_ready_already_live_and_superseded() -> Result<()> {
        let v1 = timestamp_bytes(1, "2029-12-30T00:00:00Z")?;
        let v2 = timestamp_bytes(2, "2029-12-30T01:00:00Z")?;
        let v3 = timestamp_bytes(3, "2029-12-30T02:00:00Z")?;

        assert_eq!(
            classify_served_timestamp(None, &v1, 0)?,
            ServedTimestampState::ReadyToPublish
        );
        assert_eq!(
            classify_served_timestamp(Some(&v1), &v2, 1)?,
            ServedTimestampState::ReadyToPublish
        );
        assert_eq!(
            classify_served_timestamp(Some(&v2), &v2, 1)?,
            ServedTimestampState::AlreadyLive
        );
        assert_eq!(
            classify_served_timestamp(Some(&v3), &v2, 1)?,
            ServedTimestampState::Superseded { served_version: 3 }
        );
        Ok(())
    }
}
