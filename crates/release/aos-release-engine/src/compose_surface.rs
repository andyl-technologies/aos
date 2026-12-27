//! Atomic composition of registry, release-target, and TUF publication bytes.
//!
//! The composed tree is the extra surface content (TUF metadata and the
//! release record) that `step publish --surface` overlays on the projected
//! bundle, or that `step timestamp publish` renews, for one destination.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::ManifestEnvelopeV1;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::tuf::{
    ImmutableTufSetV1, TufEnvelopeV1, TufReleaseExpectation, TufRootTrust,
    verify_immutable_set_with_tier, verify_timestamp,
};

use crate::options::ReleaseComposeSurfaceArgs;

use super::verify::VerifiedBundle;
use super::{capture, verify};

struct VerifiedTufSurface {
    set: ImmutableTufSetV1,
    root_bytes: Vec<u8>,
    targets_bytes: Vec<u8>,
    delegated_bytes: Vec<u8>,
    snapshot_bytes: Vec<u8>,
    timestamp_version: u64,
    timestamp_bytes: Vec<u8>,
}

fn load_and_verify_tuf_surface(
    args: &ReleaseComposeSurfaceArgs,
    plan: &ReleasePlan,
    manifest_envelope_digest: Sha256Digest,
) -> Result<VerifiedTufSurface> {
    let (root, root_bytes) = read_envelope(&args.root, "TUF root")?;
    let previous_root = args
        .previous_root
        .as_ref()
        .map(|path| read_envelope(path, "previous TUF root").map(|value| value.0))
        .transpose()?;
    let (targets, targets_bytes) = read_envelope(&args.targets, "TUF targets")?;
    let (delegated, delegated_bytes) = read_envelope(&args.delegated, "delegated TUF targets")?;
    let (snapshot, snapshot_bytes) = read_envelope(&args.snapshot, "TUF snapshot")?;
    let (timestamp, timestamp_bytes) = read_envelope(&args.timestamp, "TUF timestamp")?;
    let set = ImmutableTufSetV1 {
        root,
        targets,
        delegated,
        snapshot,
    };
    let now =
        aos_release_format::validation::parse_utc_rfc3339(&args.now, "surface verification time")?;
    let root_keys = verify::load_trusted_keys(&args.trusted_root_keys)?;
    let root_trust = TufRootTrust {
        keys: &root_keys,
        threshold: args.trusted_root_threshold,
    };
    verify_immutable_set_with_tier(
        &set,
        &root_trust,
        previous_root.as_ref(),
        now,
        &TufReleaseExpectation {
            registry: &plan.registry,
            release_id: &plan.release_id,
            release_class: plan.release_class,
            manifest_digest: manifest_envelope_digest,
        },
        plan.registry_tier,
    )?;
    verify_timestamp(
        &timestamp,
        &set.root.signed,
        &set.snapshot,
        (args.previous_timestamp_version > 0).then_some(args.previous_timestamp_version),
        now,
    )?;
    if timestamp.signed.version
        != args
            .previous_timestamp_version
            .checked_add(1)
            .context("timestamp version overflowed")?
    {
        bail!("composed timestamp version must increase by exactly one");
    }

    Ok(VerifiedTufSurface {
        set,
        root_bytes,
        targets_bytes,
        delegated_bytes,
        snapshot_bytes,
        timestamp_version: timestamp.signed.version,
        timestamp_bytes,
    })
}

fn install_authorized_release_record(
    surface: &Path,
    plan: &ReleasePlan,
    set: &ImmutableTufSetV1,
    release_record: Option<&Path>,
) -> Result<()> {
    // The record is installed only as the delegated role authorized it: the
    // exact bytes named by the target entry, at the entry's path. A record
    // supplied without an entry, or an entry without a record, fails closed.
    let authorized_record = set
        .delegated
        .signed
        .targets
        .iter()
        .find(|target| target.release_id == plan.release_id)
        .and_then(|target| target.record.as_ref());
    match (authorized_record, release_record) {
        (None, None) => Ok(()),
        (Some(entry), Some(path)) => {
            let bytes = crate::read_canonical(path, "release record")?;
            if Sha256Digest::of_bytes(&bytes) != entry.digest
                || bytes.len() as u64 != entry.length
                || entry.path
                    != aos_release_format::record::record_path(plan.release_class, &plan.version)
            {
                bail!("release record does not match its delegated TUF target");
            }
            install_immutable(&surface.join(&entry.path), &bytes)
        }
        (Some(_), None) => {
            bail!("delegated TUF targets authorize a release record that was not supplied")
        }
        (None, Some(_)) => bail!("release record supplied without a delegated TUF target entry"),
    }
}

fn install_tuf_metadata(surface: &Path, tuf_surface: &VerifiedTufSurface) -> Result<()> {
    let tuf = surface.join("tuf");
    fs::create_dir_all(&tuf)?;
    let set = &tuf_surface.set;
    for (name, bytes) in [
        (
            format!("{}.root.json", set.root.signed.version),
            tuf_surface.root_bytes.as_slice(),
        ),
        (
            format!("{}.targets.json", set.targets.signed.version),
            tuf_surface.targets_bytes.as_slice(),
        ),
        (
            format!(
                "{}.{}.json",
                set.delegated.signed.version,
                set.delegated.signed.role.as_str()
            ),
            tuf_surface.delegated_bytes.as_slice(),
        ),
        (
            format!("{}.snapshot.json", set.snapshot.signed.version),
            tuf_surface.snapshot_bytes.as_slice(),
        ),
    ] {
        install_immutable(&tuf.join(name), bytes)?;
    }
    install_mutable(&tuf.join("timestamp.json"), &tuf_surface.timestamp_bytes)
}

pub(super) fn run(args: &ReleaseComposeSurfaceArgs, printer: &Printer) -> Result<()> {
    if args.output.exists() {
        bail!(
            "composed release surface already exists: {}",
            args.output.display()
        );
    }
    let plan_bytes = crate::read_canonical(&args.plan, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let destination = plan.destination(&args.to)?;
    let captured = capture::bundle(&args.bundle)?;
    if captured.plan_bytes != plan_bytes {
        bail!("release bundle plan differs from the surface plan");
    }
    let manifest_keys = verify::load_trusted_keys(&args.manifest_keys)?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &manifest_keys,
    )?;
    let manifest: ManifestEnvelopeV1 =
        canonical::from_slice(&captured.manifest_bytes, "release manifest")?;
    if manifest.payload.release_id != plan.release_id {
        bail!("release manifest identity differs from the surface plan");
    }

    let manifest_envelope_digest = Sha256Digest::of_bytes(&captured.manifest_bytes);
    let tuf_surface = load_and_verify_tuf_surface(args, &plan, manifest_envelope_digest)?;

    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-release-surface-")
        .tempdir_in(parent)?;
    let surface = temporary.path().join("surface");
    capture::stage_surface_tree(&args.base_surface, &surface)?;

    install_immutable(
        &surface.join(format!(
            "releases/{}/{}/release-manifest.json",
            tuf_surface.set.delegated.signed.role.as_str(),
            plan.version
        )),
        &captured.manifest_bytes,
    )?;
    install_authorized_release_record(
        &surface,
        &plan,
        &tuf_surface.set,
        args.release_record.as_deref(),
    )?;
    install_tuf_metadata(&surface, &tuf_surface)?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &surface,
        rustix::fs::CWD,
        &args.output,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent)?.sync_all()?;

    emit_compose_result(
        printer,
        &destination.name,
        &summary.release_id,
        manifest_envelope_digest,
        &tuf_surface,
        &args.output,
    );
    Ok(())
}

/// Composes a destination surface directly from an already-verified bundle.
///
/// Materializes the bundle's surface projection straight into a same-filesystem
/// staging directory next to `args.output` via read-only hardlinks, avoiding
/// redundant full-bundle capture passes and cross-device staging copies.
pub(super) fn compose_from_verified(
    args: &ReleaseComposeSurfaceArgs,
    bundle: &VerifiedBundle,
    layout: &aos_release_coordinator::surface_layout::SurfaceLayout,
    printer: &Printer,
) -> Result<()> {
    if args.output.exists() {
        bail!(
            "composed release surface already exists: {}",
            args.output.display()
        );
    }
    let plan_bytes = crate::read_canonical(&args.plan, "release plan")?;
    if bundle.captured.plan_bytes != plan_bytes {
        bail!("release bundle plan differs from the surface plan");
    }
    let plan = &bundle.plan;
    let destination = plan.destination(&args.to)?;
    let manifest_envelope_digest = Sha256Digest::of_bytes(&bundle.captured.manifest_bytes);
    let tuf_surface = load_and_verify_tuf_surface(args, plan, manifest_envelope_digest)?;

    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-release-surface-")
        .tempdir_in(parent)?;
    let surface = temporary.path().join("surface");
    aos_release_coordinator::surface_layout::materialize_into(
        &args.bundle,
        &bundle.captured.files,
        layout,
        &bundle.captured.manifest_bytes,
        &surface,
    )?;

    install_authorized_release_record(
        &surface,
        plan,
        &tuf_surface.set,
        args.release_record.as_deref(),
    )?;
    install_tuf_metadata(&surface, &tuf_surface)?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &surface,
        rustix::fs::CWD,
        &args.output,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent)?.sync_all()?;

    emit_compose_result(
        printer,
        &destination.name,
        &bundle.summary.release_id,
        manifest_envelope_digest,
        &tuf_surface,
        &args.output,
    );
    Ok(())
}

fn emit_compose_result(
    printer: &Printer,
    destination: &str,
    release_id: &str,
    manifest_envelope_digest: Sha256Digest,
    tuf_surface: &VerifiedTufSurface,
    output: &Path,
) {
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.compose-surface-result/v1",
        "destination": destination,
        "release_id": release_id,
        "manifest_envelope_digest": manifest_envelope_digest,
        "snapshot_version": tuf_surface.set.snapshot.signed.version,
        "timestamp_version": tuf_surface.timestamp_version,
        "output": output,
    })) {
        return;
    }
    printer.success(&format!(
        "Composed release {release_id} with TUF snapshot {} and timestamp {} at {}",
        tuf_surface.set.snapshot.signed.version,
        tuf_surface.timestamp_version,
        output.display()
    ));
}

fn read_envelope<T>(path: &Path, label: &str) -> Result<(TufEnvelopeV1<T>, Vec<u8>)>
where
    T: serde::de::DeserializeOwned,
{
    let bytes = crate::read_canonical(path, label)?;
    let envelope = canonical::from_slice(&bytes, label)?;
    Ok((envelope, bytes))
}

fn install_immutable(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        if capture::control_file(path, "existing immutable surface object")? == bytes {
            return Ok(());
        }
        bail!("immutable surface object collision at {}", path.display());
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn install_mutable(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immutable_install_allows_only_identical_existing_bytes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("object");
        install_immutable(&path, b"exact")?;
        install_immutable(&path, b"exact")?;
        assert!(install_immutable(&path, b"different").is_err());
        Ok(())
    }

    #[test]
    fn mutable_install_replaces_only_inside_private_composition() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("timestamp.json");
        install_mutable(&path, b"old")?;
        install_mutable(&path, b"new")?;
        assert_eq!(fs::read(path)?, b"new");
        Ok(())
    }
}
