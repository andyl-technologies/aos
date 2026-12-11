//! Staged package TOML provenance extraction, downgrade checks, and entry matching.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::registry_ops::git::staged_changed_paths;
use crate::registry_ops::provenance::statement::ensure_safe_git_index_path;
use crate::registry_ops::provenance::{
    PackageProvenanceTransparencyLogEntry, PackageTomlPlatformKey, StagedPackageProvenanceMeta,
};

use super::index::{
    git_index_safe_file_bytes, git_ls_files, git_ls_tree_files, git_tree_file_bytes,
};

pub(super) fn validate_staged_package_toml_provenance_entries(
    dir: &Path,
    log_entries: &[PackageProvenanceTransparencyLogEntry],
) -> Result<()> {
    for meta in staged_package_toml_provenance_entries(dir)? {
        let entry = unique_staged_package_transparency_entry(log_entries, &meta)?;
        ensure_staged_package_matches_transparency_entry(&meta, entry)?;
    }
    Ok(())
}

pub(in crate::registry_ops) fn validate_staged_toml_requirements(dir: &Path) -> Result<()> {
    for path in staged_changed_paths(dir)? {
        if !is_package_toml_path(&path) {
            continue;
        }
        let Some(bytes) = git_index_safe_file_bytes(dir, &path)? else {
            continue;
        };
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("decoding staged package metadata {path} as UTF-8"))?;
        let value: toml::Value = toml::from_str(text)
            .with_context(|| format!("parsing staged package metadata {path}"))?;
        package_toml_platform_entries(&path, &value, "staged")?;
    }
    Ok(())
}

pub(super) fn staged_package_toml_provenance_entries(
    dir: &Path,
) -> Result<Vec<StagedPackageProvenanceMeta>> {
    package_toml_provenance_entries_from_paths(dir, staged_changed_paths(dir)?, true)
}

pub(super) fn indexed_package_toml_provenance_entries(
    dir: &Path,
) -> Result<Vec<StagedPackageProvenanceMeta>> {
    package_toml_provenance_entries_from_paths(dir, git_ls_files(dir, "packages")?, false)
}

pub(super) fn head_package_toml_provenance_entries(
    dir: &Path,
) -> Result<Vec<StagedPackageProvenanceMeta>> {
    let mut metas = Vec::new();
    for path in git_ls_tree_files(dir, "HEAD", "packages")? {
        if !is_package_toml_path(&path) {
            continue;
        }
        let Some(bytes) = git_tree_file_bytes(dir, "HEAD", &path)? else {
            continue;
        };
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("decoding HEAD package metadata {path} as UTF-8"))?;
        let value: toml::Value = toml::from_str(text)
            .with_context(|| format!("parsing HEAD package metadata {path}"))?;
        for (key, platform_entry) in package_toml_platform_entries(&path, &value, "HEAD")? {
            collect_platform_provenance_metas(&path, &key, platform_entry, &mut metas)?;
        }
    }
    Ok(metas)
}

fn package_toml_provenance_entries_from_paths(
    dir: &Path,
    paths: Vec<String>,
    check_downgrade: bool,
) -> Result<Vec<StagedPackageProvenanceMeta>> {
    let mut metas = Vec::new();
    for path in paths {
        if !is_package_toml_path(&path) {
            continue;
        }
        let Some(bytes) = git_index_safe_file_bytes(dir, &path)? else {
            continue;
        };
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("decoding staged package metadata {path} as UTF-8"))?;
        let value: toml::Value = toml::from_str(text)
            .with_context(|| format!("parsing staged package metadata {path}"))?;
        let staged_entries = package_toml_platform_entries(&path, &value, "staged")?;
        if check_downgrade {
            ensure_staged_package_provenance_not_downgraded(dir, &path, &staged_entries)?;
        }
        for (key, platform_entry) in staged_entries {
            collect_platform_provenance_metas(&path, &key, platform_entry, &mut metas)?;
        }
    }
    Ok(metas)
}

fn collect_platform_provenance_metas(
    path: &str,
    key: &PackageTomlPlatformKey,
    platform_entry: &toml::Value,
    metas: &mut Vec<StagedPackageProvenanceMeta>,
) -> Result<()> {
    metas.extend(named_output_provenance_entries(path, key, platform_entry)?);
    let Some(provenance) = platform_entry
        .get("provenance")
        .and_then(toml::Value::as_str)
    else {
        return Ok(());
    };
    metas.push(StagedPackageProvenanceMeta {
        path: path.to_string(),
        package: key.package.clone(),
        version: key.version.clone(),
        platform: key.platform.clone(),
        store_path: staged_package_string_field(path, key, platform_entry, "store_path")?,
        source_drv: staged_package_string_field(path, key, platform_entry, "source_drv")?,
        source_nar_hash: staged_package_string_field(path, key, platform_entry, "source_nar_hash")?,
        root_digest: staged_package_string_field(path, key, platform_entry, "root_digest")?,
        root_hash: staged_package_optional_string_field(path, key, platform_entry, "root_hash")?,
        root_hash_sig: staged_package_optional_string_field(
            path,
            key,
            platform_entry,
            "root_hash_sig",
        )?,
        provenance: provenance.to_string(),
        measurement: staged_package_string_field(path, key, platform_entry, "measurement")?,
    });
    Ok(())
}

fn ensure_staged_package_provenance_not_downgraded(
    dir: &Path,
    path: &str,
    staged_entries: &[(PackageTomlPlatformKey, &toml::Value)],
) -> Result<()> {
    let staged_by_key = staged_entries
        .iter()
        .map(|(key, entry)| (key.clone(), *entry))
        .collect::<BTreeMap<_, _>>();
    for (key, entry) in &staged_by_key {
        if let Some(provenance) = entry.get("provenance")
            && !provenance.is_str()
        {
            bail!(
                "staged package metadata {path} {} {} {} provenance must be a string",
                key.package,
                key.version,
                key.platform
            );
        }
    }
    let Some(head_bytes) = git_tree_file_bytes(dir, "HEAD", path)? else {
        return Ok(());
    };
    let head_text = std::str::from_utf8(&head_bytes)
        .with_context(|| format!("decoding HEAD package metadata {path} as UTF-8"))?;
    let head_value: toml::Value = toml::from_str(head_text)
        .with_context(|| format!("parsing HEAD package metadata {path}"))?;
    for (key, head_entry) in package_toml_platform_entries(path, &head_value, "HEAD")? {
        let head_outputs = named_output_provenance_entries(path, &key, head_entry)?;
        let staged_outputs = staged_by_key
            .get(&key)
            .map(|entry| named_output_provenance_entries(path, &key, entry))
            .transpose()?
            .unwrap_or_default();
        for committed in head_outputs {
            if !staged_outputs
                .iter()
                .any(|candidate| candidate.store_path == committed.store_path)
            {
                bail!(
                    "staged package metadata {path} removes committed named-output provenance for {}",
                    committed.store_path
                );
            }
        }
        let Some(head_provenance) = head_entry.get("provenance").and_then(toml::Value::as_str)
        else {
            continue;
        };
        let Some(staged_entry) = staged_by_key.get(&key) else {
            continue;
        };
        if staged_entry
            .get("provenance")
            .and_then(toml::Value::as_str)
            .is_none()
        {
            bail!(
                "staged package metadata {path} {} {} {} removes committed provenance '{}'",
                key.package,
                key.version,
                key.platform,
                head_provenance
            );
        }
    }
    Ok(())
}

fn named_output_provenance_entries(
    path: &str,
    key: &PackageTomlPlatformKey,
    platform: &toml::Value,
) -> Result<Vec<StagedPackageProvenanceMeta>> {
    let mut metas = Vec::new();
    let Some(outputs) = platform
        .get("named_outputs")
        .and_then(toml::Value::as_table)
    else {
        return Ok(metas);
    };
    for (output, metadata) in outputs {
        let Some(facts) = metadata.get("attestation") else {
            continue;
        };
        anyhow::ensure!(
            facts.is_table(),
            "named output {output} attestation must be a table"
        );
        let Some(provenance_value) = facts.get("provenance") else {
            continue;
        };
        let provenance = provenance_value
            .as_str()
            .with_context(|| format!("named output {output} provenance must be a string"))?;
        let field = |table: &toml::Value, name: &str| -> Result<String> {
            staged_package_string_field(path, key, table, name)
                .with_context(|| format!("reading evidence for named output {output}"))
        };
        metas.push(StagedPackageProvenanceMeta {
            path: path.to_string(),
            package: key.package.clone(),
            version: key.version.clone(),
            platform: key.platform.clone(),
            store_path: field(metadata, "store_path")?,
            source_drv: field(platform, "source_drv")?,
            source_nar_hash: field(platform, "source_nar_hash")?,
            root_digest: field(facts, "root_digest")?,
            measurement: field(facts, "measurement")?,
            root_hash: staged_package_optional_string_field(path, key, facts, "root_hash")?,
            root_hash_sig: staged_package_optional_string_field(path, key, facts, "root_hash_sig")?,
            provenance: provenance.to_string(),
        });
    }
    Ok(metas)
}

fn package_toml_platform_entries<'a>(
    path: &str,
    value: &'a toml::Value,
    source: &str,
) -> Result<Vec<(PackageTomlPlatformKey, &'a toml::Value)>> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let package = value
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
        .with_context(|| format!("{source} package metadata {path} missing package.name"))?;
    let Some(versions_value) = value.get("versions") else {
        return Ok(entries);
    };
    let versions = versions_value
        .as_array()
        .with_context(|| format!("{source} package metadata {path} versions must be an array"))?;
    for version_entry in versions {
        let version = version_entry
            .get("version")
            .and_then(toml::Value::as_str)
            .with_context(|| {
                format!("{source} package metadata {path} has a version missing version")
            })?;
        let Some(platforms_value) = version_entry.get("platforms") else {
            continue;
        };
        let platforms = platforms_value.as_table().with_context(|| {
            format!("{source} package metadata {path} version {version} platforms must be a table")
        })?;
        for (platform, platform_entry) in platforms {
            let key = PackageTomlPlatformKey {
                package: package.to_string(),
                version: version.to_string(),
                platform: platform.to_string(),
            };
            if !seen.insert(key.clone()) {
                bail!(
                    "{source} package metadata {path} has duplicate {} {} {} platform entries",
                    key.package,
                    key.version,
                    key.platform
                );
            }
            entries.push((key, platform_entry));
        }
    }
    Ok(entries)
}

pub(super) fn unique_staged_package_transparency_entry<'a>(
    log_entries: &'a [PackageProvenanceTransparencyLogEntry],
    meta: &StagedPackageProvenanceMeta,
) -> Result<&'a PackageProvenanceTransparencyLogEntry> {
    let mut matches = log_entries
        .iter()
        .filter(|entry| entry.body.provenance == meta.provenance);
    let entry = matches.next().with_context(|| {
        format!(
            "staged package metadata {} declares provenance '{}' with no transparency log entry",
            meta.path, meta.provenance
        )
    })?;
    if matches.next().is_some() {
        bail!(
            "staged package metadata {} declares provenance '{}' with duplicate transparency log entries",
            meta.path,
            meta.provenance
        );
    }
    Ok(entry)
}

pub(super) fn ensure_staged_package_matches_transparency_entry(
    meta: &StagedPackageProvenanceMeta,
    entry: &PackageProvenanceTransparencyLogEntry,
) -> Result<()> {
    ensure_staged_package_field(meta, "package", &entry.body.package, &meta.package)?;
    ensure_staged_package_field(meta, "version", &entry.body.version, &meta.version)?;
    ensure_staged_package_field(meta, "platform", &entry.body.platform, &meta.platform)?;
    ensure_staged_package_field(meta, "store_path", &entry.body.store_path, &meta.store_path)?;
    let entry_root_digest = entry
        .body
        .root_digest
        .as_deref()
        .or(entry.body.root_hash.as_deref())
        .context("package transparency entry missing root_digest")?;
    ensure_staged_package_field(meta, "root_digest", entry_root_digest, &meta.root_digest)?;
    ensure_staged_package_optional_field(
        meta,
        "root_hash",
        entry.body.root_hash.as_deref(),
        meta.root_hash.as_deref(),
    )?;
    ensure_staged_package_optional_field(
        meta,
        "root_hash_sig",
        entry.body.root_hash_sig.as_deref(),
        meta.root_hash_sig.as_deref(),
    )?;
    ensure_staged_package_field(
        meta,
        "measurement",
        &entry.body.measurement,
        &meta.measurement,
    )?;
    ensure_staged_package_source(meta, entry)
}

fn ensure_staged_package_source(
    meta: &StagedPackageProvenanceMeta,
    entry: &PackageProvenanceTransparencyLogEntry,
) -> Result<()> {
    if let Some(source) = &entry.body.source {
        ensure_staged_package_field(meta, "source_drv", &source.store_path, &meta.source_drv)?;
        ensure_staged_package_field(
            meta,
            "source_nar_hash",
            &source.nar_hash,
            &meta.source_nar_hash,
        )?;
        return Ok(());
    }
    if !meta.source_drv.is_empty() || !meta.source_nar_hash.is_empty() {
        bail!(
            "staged package metadata {} {} {} {} declares source metadata but transparency log entry has no source dependency",
            meta.path,
            meta.package,
            meta.version,
            meta.platform
        );
    }
    Ok(())
}

fn is_package_toml_path(path: &str) -> bool {
    path.starts_with("packages/")
        && path.ends_with(".toml")
        && ensure_safe_git_index_path(path).is_ok()
}

fn staged_package_string_field(
    path: &str,
    key: &PackageTomlPlatformKey,
    entry: &toml::Value,
    field: &str,
) -> Result<String> {
    entry
        .get(field)
        .and_then(toml::Value::as_str)
        .map(ToString::to_string)
        .with_context(|| {
            format!(
                "staged package metadata {path} {} {} {} missing {field}",
                key.package, key.version, key.platform
            )
        })
}

fn staged_package_optional_string_field(
    path: &str,
    key: &PackageTomlPlatformKey,
    entry: &toml::Value,
    field: &str,
) -> Result<Option<String>> {
    match entry.get(field) {
        Some(value) => value
            .as_str()
            .map(|value| Some(value.to_string()))
            .with_context(|| {
                format!(
                    "staged package metadata {path} {} {} {} {field} must be a string",
                    key.package, key.version, key.platform
                )
            }),
        None => Ok(None),
    }
}

fn ensure_staged_package_field(
    meta: &StagedPackageProvenanceMeta,
    field: &str,
    expected: &str,
    actual: &str,
) -> Result<()> {
    if expected != actual {
        bail!(
            "staged package metadata {} {} {} {} {field} mismatch: expected '{}', got '{}'",
            meta.path,
            meta.package,
            meta.version,
            meta.platform,
            expected,
            actual
        );
    }
    Ok(())
}

fn ensure_staged_package_optional_field(
    meta: &StagedPackageProvenanceMeta,
    field: &str,
    expected: Option<&str>,
    actual: Option<&str>,
) -> Result<()> {
    if expected != actual {
        bail!(
            "staged package metadata {} {} {} {} {field} mismatch: expected '{}', got '{}'",
            meta.path,
            meta.package,
            meta.version,
            meta.platform,
            expected.unwrap_or("<absent>"),
            actual.unwrap_or("<absent>")
        );
    }
    Ok(())
}
