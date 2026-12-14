//! Release identity, entry coordinate, and primary-output validation.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use aos_registry_format::consumer::validate_package_name;
use aos_registry_format::release::RegistryReleaseEntry;
use aos_release_format::platform::Platform;

use super::super::super::verify_surface::{
    is_identifier_byte, is_output_name_byte, require_git_oid, require_sha256,
    validate_registry_identity,
};

pub(super) fn validate_release_identity_and_entries(
    registry: &str,
    base_commit: &str,
    release: &str,
    plan_digest: &str,
    entries: &[RegistryReleaseEntry],
) -> Result<()> {
    validate_registry_identity(registry)?;
    require_git_oid(base_commit)?;
    semver::Version::parse(release).context("invalid registry release version")?;
    require_sha256(plan_digest, "plan digest")?;
    if entries.is_empty() {
        bail!("registry release intent has no entries");
    }

    let mut ids = BTreeSet::new();
    let mut coordinates = BTreeSet::new();
    let mut coordinate_paths = BTreeSet::new();
    let mut primary_outputs = BTreeMap::new();
    let mut previous_id: Option<&str> = None;

    for entry in entries {
        validate_entry_fields(entry)?;
        if !ids.insert(&entry.id) {
            bail!("duplicate registry release entry id '{}'", entry.id);
        }
        if previous_id.is_some_and(|previous| previous >= entry.id.as_str()) {
            bail!("registry release entries must be strictly ordered by id");
        }
        previous_id = Some(&entry.id);
        if !coordinates.insert((&entry.name, &entry.version, &entry.platform, &entry.output)) {
            bail!(
                "duplicate registry release output {}/{}/{}/{}",
                entry.name,
                entry.version,
                entry.platform,
                entry.output
            );
        }
        if !coordinate_paths.insert((
            &entry.name,
            &entry.version,
            &entry.platform,
            &entry.store_path,
        )) {
            bail!(
                "registry release coordinate {}/{}/{} repeats store path {}",
                entry.name,
                entry.version,
                entry.platform,
                entry.store_path
            );
        }
        primary_outputs
            .entry((&entry.name, &entry.version, &entry.platform))
            .and_modify(|has_primary| *has_primary |= entry.output == "out")
            .or_insert(entry.output == "out");
    }

    for ((name, version, platform), has_primary) in primary_outputs {
        if !has_primary {
            bail!("registry release coordinate {name}/{version}/{platform} has no out output");
        }
    }
    Ok(())
}

fn validate_entry_fields(entry: &RegistryReleaseEntry) -> Result<()> {
    if entry.id.is_empty() || !entry.id.bytes().all(is_identifier_byte) {
        bail!("invalid registry release entry id '{}'", entry.id);
    }
    validate_package_name(&entry.name)?;
    aos_registry_format::package_version::validate_package_version(&entry.version)
        .with_context(|| format!("invalid version for entry '{}'", entry.id))?;
    if entry.platform.parse::<Platform>().is_err() {
        bail!("entry '{}' has unsupported platform", entry.id);
    }
    if !entry.store_path.starts_with("/nix/store/") {
        bail!("entry '{}' has invalid store path", entry.id);
    }
    if entry.output.is_empty()
        || entry.output.len() > 256
        || !entry.output.bytes().all(is_output_name_byte)
    {
        bail!("entry '{}' has invalid Nix output name", entry.id);
    }
    Ok(())
}
