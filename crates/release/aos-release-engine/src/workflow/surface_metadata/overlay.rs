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
use aos_release_format::plan::{PlannedDestination, ReleasePlan, SurfaceRole};
use aos_release_format::tuf::TufRole;

use super::super::super::{compose_surface, timestamp, verify};
use super::super::keys;
use super::super::planner::format_time;
use super::super::steps::Driver;
use super::super::workdir;
use super::{MetadataFiles, TIMESTAMP_PATH, create_parent, previous_version, require_tuf};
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
            let trusted_keys = keys::trusted(config)?;
            let bundle = verify::verified_bundle(&work.bundle(), &trusted_keys)?;
            let layout =
                surface_layout::plan_surface_layout(&work.bundle(), &bundle.manifest.payload)?;
            let projected = surface_layout::materialize(
                &work.bundle(),
                &bundle.captured.files,
                &layout,
                &bundle.captured.manifest_bytes,
                None,
            )?;
            compose_surface::run(
                &ReleaseComposeSurfaceArgs {
                    to: name.to_owned(),
                    release_record: (destination.surface == SurfaceRole::Production)
                        .then(|| work.release_record(name)),
                    plan: work.plan(),
                    bundle: work.bundle(),
                    manifest_keys: trusted_keys,
                    base_surface: projected.root().to_path_buf(),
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
    pub(in super::super) async fn publish_timestamp(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let session = self.session;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(&session.config)?;
        let refreshed = work.refreshed_timestamp(name);
        let metadata = MetadataFiles::find(&work.tuf_metadata(name), &session.plan)?;
        timestamp::run(
            &ReleaseTimestampCommand::Publish(ReleaseTimestampPublishArgs {
                to: name.to_owned(),
                plan: work.plan(),
                root: metadata.root,
                snapshot: metadata.snapshot,
                previous_version: previous_version(&refreshed)?,
                timestamp: refreshed,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                registry_surface: work.composed_surface(name),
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
