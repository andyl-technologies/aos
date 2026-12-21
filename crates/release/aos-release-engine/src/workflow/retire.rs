//! `aos maintain release retire`: safely move stale or failed work directories aside.
//!
//! Replaces manual `mv`/`rm` work-directory surgery with an atomic
//! `RENAME_NOREPLACE` move to `<name>.retired-<n>`. Never deletes evidence and
//! never modifies finalized or already-published outputs.

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::state::ReleaseState;

use super::workdir::{self, Phase, WorkDir};
use super::{Session, confirm_action};
use crate::options::{ReleaseRetireArgs, ReleaseRetireTarget};

/// Moves the selected stale or failed work directory aside to `<name>.retired-<n>`.
///
/// # Errors
/// Returns an error when required selector flags are missing, the target does
/// not exist or cannot be retired safely (for example after finalization or
/// timestamp publication), confirmation is declined, or the no-clobber rename
/// fails.
pub(super) fn run(args: &ReleaseRetireArgs, printer: &Printer) -> Result<()> {
    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let source = resolve_target(&session, args)?;
    let retired = workdir::next_retired_path(&source)?;

    let relative_source = session.work.relative(&source);
    let relative_retired = session.work.relative(&retired);

    confirm_action(
        &format!("Retire {relative_source} to {relative_retired}?"),
        args.yes,
        "retire work directory",
    )?;

    workdir::rename_noreplace(&source, &retired)?;

    if args.target == ReleaseRetireTarget::Image {
        normalize_retired_image_staging_trees(&retired)?;
    }

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-retire/v1",
        "release_id": session.plan.release_id,
        "target": target_name(args.target),
        "source": relative_source,
        "retired_to": relative_retired,
    })) {
        return Ok(());
    }
    printer.success(&format!("Retired {relative_source} to {relative_retired}"));
    Ok(())
}

/// Resolves and validates the exact path to retire for `args.target`.
fn resolve_target(session: &Session, args: &ReleaseRetireArgs) -> Result<PathBuf> {
    let work = &session.work;
    match args.target {
        ReleaseRetireTarget::Image => resolve_image_target(session, args),
        ReleaseRetireTarget::Registry => {
            if args.to.is_some() || args.phase.is_some() {
                bail!("--target registry does not accept --to or --phase");
            }
            require_unfinalized(work, "registry")?;
            let path = work.join("registry");
            if !path.exists() {
                bail!("{} does not exist; nothing to retire", work.relative(&path));
            }
            Ok(path)
        }
        ReleaseRetireTarget::Qualification => {
            let destination_name = args
                .to
                .as_deref()
                .context("--target qualification requires --to <destination>")?;
            let phase_raw = args
                .phase
                .as_deref()
                .context("--target qualification requires --phase <staging|rollout-N|complete>")?;
            let destination = session.destination(destination_name)?;
            let phase = Phase::parse(phase_raw)?;
            if let Some((_, journal)) = work.latest_journal(&session.plan)?
                && journal.summary.state_of(&destination.name) == Some(ReleaseState::Complete)
            {
                bail!(
                    "{} is already complete; its qualification evidence cannot be retired",
                    destination.name
                );
            }
            let path = work.phase(&destination.name, phase);
            if !path.exists() {
                bail!("{} does not exist; nothing to retire", work.relative(&path));
            }
            Ok(path)
        }
        ReleaseRetireTarget::Timestamp => {
            if args.phase.is_some() {
                bail!("--target timestamp does not accept --phase");
            }
            let destination_name = args
                .to
                .as_deref()
                .context("--target timestamp requires --to <destination>")?;
            let destination = session.destination(destination_name)?;
            if work.timestamp_publication(&destination.name).exists() {
                bail!(
                    "timestamp for {} was already published; it cannot be retired",
                    destination.name
                );
            }
            let path = work.timestamp_attempt(&destination.name);
            if !path.exists() {
                bail!("{} does not exist; nothing to retire", work.relative(&path));
            }
            Ok(path)
        }
    }
}

/// Resolves an image finalization directory to retire, either by explicit
/// `--platform`/`--variant` or by discovering the sole incomplete attempt.
fn resolve_image_target(session: &Session, args: &ReleaseRetireArgs) -> Result<PathBuf> {
    if args.to.is_some() || args.phase.is_some() {
        bail!("--target image does not accept --to or --phase");
    }
    let work = &session.work;
    require_unfinalized(work, "image")?;

    match (args.platform.as_deref(), args.variant.as_deref()) {
        (Some(platform_raw), Some(variant)) => {
            let platform: Platform = platform_raw.parse()?;
            let path = work.image_work(platform, variant);
            if !path.exists() {
                bail!("{} does not exist; nothing to retire", work.relative(&path));
            }
            Ok(path)
        }
        (Some(_), None) | (None, Some(_)) => {
            bail!("--platform and --variant must be supplied together for --target image")
        }
        (None, None) => {
            let mut incomplete = Vec::new();
            for image in &session.plan.images {
                for cell in &image.platforms {
                    if !matches!(cell.decision, MatrixCell::Artifact { .. }) {
                        continue;
                    }
                    let path = work.image_work(cell.platform, &image.system_variant);
                    if path.exists() && !path.join("finalized/finalized-image-set.json").is_file() {
                        incomplete.push(path);
                    }
                }
            }
            match incomplete.as_slice() {
                [only] => Ok(only.clone()),
                [] => bail!(
                    "no incomplete image finalization directory found; pass --platform and \
                     --variant to retire a specific image directory"
                ),
                many => {
                    let listing: Vec<String> = many
                        .iter()
                        .map(|path| format!("  - {}", work.relative(path)))
                        .collect();
                    bail!(
                        "multiple incomplete image directories exist; pass --platform and \
                         --variant to select one:\n{}",
                        listing.join("\n")
                    );
                }
            }
        }
    }
}

fn require_unfinalized(work: &WorkDir, label: &str) -> Result<()> {
    if work.finalized_journal().exists() || work.bundle().exists() {
        bail!("cannot retire {label} after the release bundle has been finalized");
    }
    Ok(())
}

const fn target_name(target: ReleaseRetireTarget) -> &'static str {
    match target {
        ReleaseRetireTarget::Image => "image",
        ReleaseRetireTarget::Registry => "registry",
        ReleaseRetireTarget::Qualification => "qualification",
        ReleaseRetireTarget::Timestamp => "timestamp",
    }
}

/// Ensures read-only unpacked staging trees inside a retired image work
/// directory are owner-writable so subsequent cleanup never fails with EACCES.
fn normalize_retired_image_staging_trees(retired: &std::path::Path) -> Result<()> {
    for relative in ["filesystem-stage/trees", "bundle-stage/recovery-scratch"] {
        let staging = retired.join(relative);
        aos_image_finalizer::filesystem::make_tree_owner_writable(&staging)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn retired_names_increment_without_clobbering_prior_attempts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("timestamp");
        fs::create_dir(&dir)?;

        let first = workdir::next_retired_path(&dir)?;
        assert_eq!(first, root.path().join("timestamp.retired-1"));
        workdir::rename_noreplace(&dir, &first)?;

        fs::create_dir(&dir)?;
        let second = workdir::next_retired_path(&dir)?;
        assert_eq!(second, root.path().join("timestamp.retired-2"));
        workdir::rename_noreplace(&dir, &second)?;

        assert!(first.is_dir());
        assert!(second.is_dir());
        assert!(!dir.exists());
        Ok(())
    }

    #[test]
    fn retiring_read_only_image_staging_trees_makes_cleanup_succeed() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image_dir = root.path().join("server");
        let store_pkg = image_dir.join("filesystem-stage/trees/root/usr/lib/aos/nix/store/pkg/bin");
        fs::create_dir_all(&store_pkg)?;
        let binary = store_pkg.join("app");
        fs::write(&binary, b"bin")?;

        fs::set_permissions(&binary, fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(&store_pkg, fs::Permissions::from_mode(0o555))?;
        fs::set_permissions(
            store_pkg.parent().context("missing pkg dir")?,
            fs::Permissions::from_mode(0o555),
        )?;

        let retired = workdir::next_retired_path(&image_dir)?;
        workdir::rename_noreplace(&image_dir, &retired)?;
        assert!(fs::remove_dir_all(&retired).is_err());

        normalize_retired_image_staging_trees(&retired)?;
        fs::remove_dir_all(&retired)?;
        assert!(!retired.exists());
        Ok(())
    }
}
