//! Composed surface TUF overlay verification for `step publish`.
//!
//! Validates a composed surface's TUF chain against independently trusted root
//! keys, binds the delegated target entry to the release manifest envelope,
//! and verifies any optional release record before admitting overlay files.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_release_coordinator::surface_layout;
use aos_release_format::artifact::BundlePath;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::tuf::{
    DelegatedTargetsMetadataV1, ImmutableTufSetV1, RootMetadataV1, SnapshotMetadataV1,
    TargetsMetadataV1, TimestampMetadataV1, TufEnvelopeV1, TufReleaseExpectation, TufRole,
    TufRootTrust, verify_immutable_set_with_tier, verify_timestamp,
};
use aos_release_format::verify::CapturedFile;
use serde::de::DeserializeOwned;

use crate::options::ReleasePublishArgs;
use crate::verify::VerifiedBundle;
use crate::{capture, tuf, verify};

/// Path of the only mutable TUF pointer in a composed surface.
const TUF_TIMESTAMP: &str = "tuf/timestamp.json";

/// Verifies a composed surface's TUF chain and returns its exact additions.
///
/// The chain is located from the surface's single snapshot (or its timestamp,
/// when present), every role keeps the plan's frozen signer policy, and the
/// immutable set verifies against the independently trusted root keys and
/// binds this release's manifest envelope. The public manifest must equal the
/// verified envelope, and a release record is admitted only as the delegated
/// role authorizes it.
///
/// # Errors
/// Returns an error for malformed or missing metadata, changed role policy,
/// invalid or expired signatures, an untrusted root, a different manifest, or
/// a release record without (or differing from) its delegated target entry.
pub(super) fn verify_overlay(
    args: &ReleasePublishArgs,
    surface: &Path,
    bundle: &VerifiedBundle,
) -> Result<Vec<CapturedFile>> {
    let plan = &bundle.plan;
    let role = TufRole::for_release(plan.release_class);
    let mut files = Vec::new();

    let timestamp = if surface.join(TUF_TIMESTAMP).exists() {
        Some(read_tuf::<TimestampMetadataV1>(
            surface,
            "timestamp.json",
            &mut files,
        )?)
    } else {
        None
    };
    let snapshot_name = match &timestamp {
        Some(timestamp) => timestamp.signed.snapshot.path.clone(),
        None => single_snapshot(surface)?,
    };
    let snapshot: TufEnvelopeV1<SnapshotMetadataV1> =
        read_tuf(surface, &snapshot_name, &mut files)?;
    let root_name = metadata_name(&snapshot.signed, ".root.json")?;
    let targets_name = metadata_name(&snapshot.signed, ".targets.json")?;
    let delegated_name = metadata_name(&snapshot.signed, &format!(".{}.json", role.as_str()))?;
    let set = ImmutableTufSetV1 {
        root: read_tuf::<RootMetadataV1>(surface, &root_name, &mut files)?,
        targets: read_tuf::<TargetsMetadataV1>(surface, &targets_name, &mut files)?,
        delegated: read_tuf::<DelegatedTargetsMetadataV1>(surface, &delegated_name, &mut files)?,
        snapshot,
    };

    for policy_role in [
        TufRole::Root,
        TufRole::Targets,
        role,
        TufRole::Snapshot,
        TufRole::Timestamp,
    ] {
        tuf::require_policy_match(&set.root.signed, plan, policy_role)?;
    }
    let trusted = verify::load_trusted_keys(&args.trusted_root_keys)?;
    let now = std::time::SystemTime::now();
    verify_immutable_set_with_tier(
        &set,
        &TufRootTrust {
            keys: &trusted,
            threshold: args.trusted_root_threshold,
        },
        None,
        now,
        &TufReleaseExpectation {
            registry: &plan.registry,
            release_id: &plan.release_id,
            release_class: plan.release_class,
            manifest_digest: Sha256Digest::of_bytes(&bundle.captured.manifest_bytes),
        },
        plan.registry_tier,
    )?;
    if let Some(timestamp) = &timestamp {
        verify_timestamp(timestamp, &set.root.signed, &set.snapshot, None, now)?;
    }

    // The projection writes the public manifest itself; a composed copy must
    // be the verified envelope.
    let manifest_path = surface_layout::manifest_path(&bundle.manifest.payload);
    if surface.join(&manifest_path).exists() {
        let bytes =
            capture::control_file(&surface.join(&manifest_path), "public release manifest")?;
        if bytes != bundle.captured.manifest_bytes {
            bail!("composed surface has a different public release manifest");
        }
        files.push(file_identity(manifest_path, &bytes)?);
    }

    let record_path = aos_release_format::record::record_path(plan.release_class, &plan.version);
    let authorized = set
        .delegated
        .signed
        .targets
        .iter()
        .find(|target| target.release_id == plan.release_id)
        .and_then(|target| target.record.as_ref());
    let present = surface.join(&record_path).exists();
    match (authorized, present) {
        (None, false) => {}
        (Some(entry), true) => {
            let bytes = capture::control_file(&surface.join(&record_path), "release record")?;
            if entry.path != record_path
                || Sha256Digest::of_bytes(&bytes) != entry.digest
                || bytes.len() as u64 != entry.length
            {
                bail!("composed release record does not match its delegated TUF target");
            }
            files.push(file_identity(record_path, &bytes)?);
        }
        (Some(_), false) => {
            bail!("delegated TUF targets authorize a release record the composed surface lacks")
        }
        (None, true) => bail!("composed surface has a release record without a delegated target"),
    }
    Ok(files)
}

/// Names the one snapshot file of a composed surface without a timestamp.
fn single_snapshot(surface: &Path) -> Result<String> {
    let directory = surface.join("tuf");
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&directory)
        .with_context(|| format!("reading composed TUF metadata {}", directory.display()))?
    {
        let name = entry?.file_name();
        let name = name
            .to_str()
            .context("composed TUF metadata has a non-UTF-8 name")?;
        if name.ends_with(".snapshot.json") {
            names.push(name.to_owned());
        }
    }
    match names.as_slice() {
        [name] => Ok(name.clone()),
        [] => bail!("composed surface has no TUF snapshot"),
        _ => bail!("composed surface has more than one TUF snapshot"),
    }
}

/// Returns the one snapshot-listed metadata file name ending in `suffix`.
fn metadata_name(snapshot: &SnapshotMetadataV1, suffix: &str) -> Result<String> {
    let mut matching = snapshot
        .metadata
        .iter()
        .filter(|entry| entry.path.ends_with(suffix));
    let entry = matching
        .next()
        .with_context(|| format!("TUF snapshot lacks its {suffix} metadata"))?;
    if matching.next().is_some() {
        bail!("TUF snapshot repeats its {suffix} metadata");
    }
    Ok(entry.path.clone())
}

/// Reads one canonical TUF envelope below `tuf/` and records its identity.
fn read_tuf<T: DeserializeOwned>(
    surface: &Path,
    name: &str,
    files: &mut Vec<CapturedFile>,
) -> Result<TufEnvelopeV1<T>> {
    if name.is_empty() || name.contains('/') {
        bail!("TUF metadata description must name one file");
    }
    let relative = format!("tuf/{name}");
    let bytes = capture::control_file(&surface.join(&relative), "composed TUF metadata")?;
    canonical::require_canonical(&bytes, "composed TUF metadata")?;
    let envelope = canonical::from_slice(&bytes, "composed TUF metadata")?;
    files.push(file_identity(relative, &bytes)?);
    Ok(envelope)
}

fn file_identity(path: String, bytes: &[u8]) -> Result<CapturedFile> {
    Ok(CapturedFile {
        path: BundlePath::parse(path)?,
        size_bytes: u64::try_from(bytes.len())?,
        sha256: Sha256Digest::of_bytes(bytes),
    })
}
