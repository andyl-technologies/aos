//! Fail-closed materialization of verified predecessor package groups into an
//! isolated release registry worktree.
//!
//! Every copied package TOML, signed provenance statement, store realisation
//! shard, and transparency-log line is written as a fresh single-link regular
//! file (`nlink == 1`) via atomic temp-file + rename so `verify_surface`'s
//! hard-link and determinism checks hold identically whether entries were
//! reused or freshly authored.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_registry_client::registry::store::{StoreEntry, StoreMap};
use aos_registry_format::consumer::package_name_bucket;

use crate::registry::store::{StoreGraphBatch, UpsertOutcome};
use crate::registry_ops::{PendingTransparencyRecord, TransparencyLogBatch};

use super::super::RegistryPackagePublication;

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROVENANCE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// A single `(package, version, platform)` group verified in a predecessor
/// registry and ready to materialize into the isolated release worktree.
pub(super) struct ReusedPredecessorGroup {
    pub package: String,
    pub version: String,
    pub platform: String,
    pub publication: RegistryPackagePublication,
    pub version_previous: Option<String>,
    pub platform_toml: toml::Value,
    pub provenance_files: Vec<(String, Vec<u8>)>,
    pub transparency_records: Vec<PendingTransparencyRecord>,
    pub store_records: Vec<(String, StoreEntry)>,
}

/// Verifies that every provenance file and reachable store record in `group`
/// can merge into `isolated` and `store_batch` without conflict.
///
/// Checking conflicts before mutating any state ensures a conflicting
/// predecessor group falls back cleanly to fresh authoring.
pub(super) fn group_compatible_with_isolated(
    isolated: &Path,
    isolated_store: Option<&StoreMap>,
    staged_store: &BTreeMap<String, StoreEntry>,
    group: &ReusedPredecessorGroup,
) -> bool {
    for (rel_path, bytes) in &group.provenance_files {
        let dest = isolated.join(rel_path);
        match aos_fs::read_regular_optional(
            &dest,
            aos_fs::RegularReadOptions::nofollow(MAX_PROVENANCE_FILE_BYTES),
        ) {
            Ok(None) => {}
            Ok(Some(existing)) if existing == *bytes => {}
            Ok(Some(_)) | Err(_) => return false,
        }
    }

    for (ia_hash, pred_entry) in &group.store_records {
        let existing_nars = staged_store
            .get(ia_hash)
            .or_else(|| isolated_store.and_then(|map| map.get(ia_hash)));
        if let Some(existing) = existing_nars {
            for realisation in &pred_entry.realisations {
                if existing.realisations.contains(realisation) {
                    continue;
                }
                let same_bytes = existing
                    .realisations
                    .iter()
                    .any(|candidate| candidate.nar == realisation.nar);
                if !same_bytes {
                    return false;
                }
            }
        }
    }

    true
}

/// Records `group`'s store entries into the in-memory compatibility tracker
/// once accepted.
pub(super) fn track_staged_store_records(
    staged_store: &mut BTreeMap<String, StoreEntry>,
    isolated_store: Option<&StoreMap>,
    group: &ReusedPredecessorGroup,
) {
    for (ia_hash, pred_entry) in &group.store_records {
        let entry = staged_store.entry(ia_hash.clone()).or_insert_with(|| {
            isolated_store
                .and_then(|map| map.get(ia_hash))
                .cloned()
                .unwrap_or_default()
        });
        for realisation in &pred_entry.realisations {
            let mut normalized = realisation.clone();
            normalized.deps.sort();
            normalized.deps.dedup();
            if !entry.realisations.contains(&normalized) {
                entry.realisations.push(normalized);
            }
        }
    }
}

/// Materializes all verified predecessor groups into `isolated` in
/// deterministic order, flushing deduplicated `store/` records and chained
/// `transparency/package-provenance.jsonl` entries atomically.
pub(super) fn materialize_reused_groups(
    isolated: &Path,
    groups: Vec<ReusedPredecessorGroup>,
) -> Result<()> {
    if groups.is_empty() {
        return Ok(());
    }

    let store_batch = StoreGraphBatch::new();
    let transparency_batch = TransparencyLogBatch::new();
    let mut written_provenance = BTreeSet::new();

    // Group TOML upserts by package so each `packages/<bucket>/<name>.toml` is
    // read and atomically written once in deterministic `(version, platform)`
    // order.
    let mut by_package = BTreeMap::<String, Vec<ReusedPredecessorGroup>>::new();
    for group in groups {
        by_package
            .entry(group.package.clone())
            .or_default()
            .push(group);
    }

    for (package, pkg_groups) in by_package {
        let Some(first) = pkg_groups.first() else {
            continue;
        };
        let publication = first.publication.clone();
        upsert_reused_package_toml(isolated, &package, &publication, &pkg_groups)?;

        for group in pkg_groups {
            for (rel_path, bytes) in group.provenance_files {
                if !written_provenance.insert(rel_path.clone()) {
                    continue;
                }
                let dest = isolated.join(&rel_path);
                let existing = aos_fs::read_regular_optional(
                    &dest,
                    aos_fs::RegularReadOptions::nofollow(MAX_PROVENANCE_FILE_BYTES),
                )
                .with_context(|| format!("checking existing provenance {}", dest.display()))?;
                match existing {
                    Some(current) if current == bytes => {}
                    Some(_) => {
                        bail!(
                            "reused provenance file '{}' conflicts with existing isolated file",
                            rel_path
                        );
                    }
                    None => {
                        aos_fs::write_atomic(
                            &dest,
                            &bytes,
                            aos_fs::AtomicWriteOptions::new()
                                .mode(0o644)
                                .create_parents(true),
                        )
                        .with_context(|| format!("writing reused provenance {}", dest.display()))?;
                    }
                }
            }

            for (ia_hash, pred_entry) in group.store_records {
                for realisation in pred_entry.realisations {
                    match store_batch.upsert_realisation(isolated, &ia_hash, realisation, false)? {
                        UpsertOutcome::Created
                        | UpsertOutcome::AlreadyPresent
                        | UpsertOutcome::Blessed => {}
                        UpsertOutcome::Conflict(_) => {
                            bail!(
                                "reused store record for '{ia_hash}' conflicts with isolated store graph"
                            );
                        }
                    }
                }
            }

            for record in group.transparency_records {
                transparency_batch.push(record);
            }
        }
    }

    store_batch
        .flush(isolated)
        .context("flushing reused predecessor store/ realisation records")?;
    transparency_batch
        .flush(isolated)
        .context("flushing reused predecessor transparency log entries")?;
    Ok(())
}

fn upsert_reused_package_toml(
    isolated: &Path,
    package: &str,
    publication: &RegistryPackagePublication,
    groups: &[ReusedPredecessorGroup],
) -> Result<()> {
    let toml_path = isolated
        .join("packages")
        .join(package_name_bucket(package))
        .join(format!("{package}.toml"));

    let existing = aos_fs::read_regular_optional(
        &toml_path,
        aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
    )
    .with_context(|| format!("reading {}", toml_path.display()))?;

    let mut document: toml::Value = match existing {
        Some(bytes) => {
            let text = String::from_utf8(bytes)
                .with_context(|| format!("decoding {} as UTF-8", toml_path.display()))?;
            toml::from_str(&text).with_context(|| format!("parsing {}", toml_path.display()))?
        }
        None => {
            let mut root = toml::map::Map::new();
            root.insert(
                "package".to_owned(),
                toml::Value::Table(toml::map::Map::new()),
            );
            root.insert("versions".to_owned(), toml::Value::Array(Vec::new()));
            toml::Value::Table(root)
        }
    };

    let root_table = document
        .as_table_mut()
        .context("package TOML root is not a table")?;
    let pkg_table = root_table
        .entry("package".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .context("package TOML [package] is not a table")?;
    pkg_table.insert("name".to_owned(), toml::Value::String(package.to_owned()));
    pkg_table.insert(
        "description".to_owned(),
        toml::Value::String(publication.description.clone()),
    );
    match &publication.homepage {
        Some(homepage) => {
            pkg_table.insert("homepage".to_owned(), toml::Value::String(homepage.clone()));
        }
        None => {
            pkg_table.remove("homepage");
        }
    }
    pkg_table.insert(
        "license".to_owned(),
        toml::Value::String(publication.license_expression.clone()),
    );
    pkg_table.insert(
        "maintainer".to_owned(),
        toml::Value::String(publication.maintainers.join(", ")),
    );

    let versions = root_table
        .entry("versions".to_owned())
        .or_insert_with(|| toml::Value::Array(Vec::new()))
        .as_array_mut()
        .context("package TOML [[versions]] is not an array")?;

    for group in groups {
        let existing_idx = versions.iter().position(|candidate| {
            candidate
                .get("version")
                .and_then(toml::Value::as_str)
                .is_some_and(|version| version == group.version)
        });
        if let Some(idx) = existing_idx {
            let ver_table = versions[idx]
                .as_table_mut()
                .context("package TOML version entry is not a table")?;
            if let Some(previous) = &group.version_previous {
                ver_table.insert("previous".to_owned(), toml::Value::String(previous.clone()));
            }
            ver_table
                .entry("platforms".to_owned())
                .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
                .as_table_mut()
                .context("package TOML platforms entry is not a table")?
                .insert(group.platform.clone(), group.platform_toml.clone());
        } else {
            let mut ver_table = toml::map::Map::new();
            ver_table.insert(
                "version".to_owned(),
                toml::Value::String(group.version.clone()),
            );
            if let Some(previous) = &group.version_previous {
                ver_table.insert("previous".to_owned(), toml::Value::String(previous.clone()));
            }
            let mut platforms = toml::map::Map::new();
            platforms.insert(group.platform.clone(), group.platform_toml.clone());
            ver_table.insert("platforms".to_owned(), toml::Value::Table(platforms));
            versions.push(toml::Value::Table(ver_table));
        }
    }

    let serialized = toml::to_string_pretty(&document)
        .with_context(|| format!("serializing reused package TOML for {package}"))?;
    aos_fs::write_atomic(
        &toml_path,
        serialized.as_bytes(),
        aos_fs::AtomicWriteOptions::new()
            .mode(0o644)
            .create_parents(true),
    )
    .with_context(|| format!("writing reused package TOML {}", toml_path.display()))?;
    Ok(())
}

/// Extracts the catalog, store-graph, provenance, transparency, and trust-roster
/// blobs of one verified SHA-256 Git commit from an object store (`objects/`)
/// into `dest` as regular single-link files.
///
/// Used by release preparation to read a cryptographically verified predecessor
/// release bundle's static Git object store without modifying the bundle or
/// copying packfiles.
///
/// # Errors
///
/// Returns an error if `objects_dir` is unreadable, `commit` is not a valid
/// SHA-256 Git commit present in `objects_dir`, the tree contains symlinks or
/// unsafe paths, or any regular file write fails.
pub fn extract_predecessor_registry_commit_tree(
    objects_dir: &Path,
    commit: &str,
    dest: &Path,
) -> Result<()> {
    if !objects_dir.is_dir() {
        bail!(
            "predecessor registry Git object store is absent at {}",
            objects_dir.display()
        );
    }
    let temp_repo = tempfile::Builder::new()
        .prefix(".aos-predecessor-repo-")
        .tempdir()
        .context("creating temporary bare repository for predecessor extraction")?;
    let mut init_opts = git2::RepositoryInitOptions::new();
    init_opts
        .bare(true)
        .object_format(git2::ObjectFormat::Sha256);
    let repo = git2::Repository::init_opts(temp_repo.path(), &init_opts)
        .context("initializing temporary bare repository for predecessor extraction")?;
    let objects_str = objects_dir
        .to_str()
        .context("predecessor registry objects path is not valid UTF-8")?;
    repo.odb()?
        .add_disk_alternate(objects_str)
        .with_context(|| {
            format!(
                "attaching predecessor registry object store {}",
                objects_dir.display()
            )
        })?;

    let commit_oid = git2::Oid::from_str_ext(commit, git2::ObjectFormat::Sha256)
        .with_context(|| format!("parsing predecessor registry commit {commit}"))?;
    let git_commit = repo.find_commit(commit_oid).with_context(|| {
        format!(
            "locating predecessor registry commit {commit} in {}",
            objects_dir.display()
        )
    })?;
    let tree = git_commit
        .tree()
        .context("reading predecessor registry commit tree")?;

    std::fs::create_dir_all(dest)
        .with_context(|| format!("creating predecessor extraction dir {}", dest.display()))?;

    let mut walk_error: Option<anyhow::Error> = None;
    tree.walk(git2::TreeWalkMode::PreOrder, |root, entry| {
        let name = match entry.name() {
            Ok(name) => name,
            Err(err) => {
                walk_error = Some(anyhow::anyhow!(
                    "predecessor tree entry name is not valid UTF-8: {err}"
                ));
                return git2::TreeWalkResult::Abort;
            }
        };
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
        {
            walk_error = Some(anyhow::anyhow!(
                "unsafe predecessor tree entry name '{name}'"
            ));
            return git2::TreeWalkResult::Abort;
        }
        let rel = if root.is_empty() {
            name.to_owned()
        } else {
            format!("{root}{name}")
        };
        let wanted = matches!(
            rel.as_str(),
            "registry.toml" | "keys.toml" | "packages" | "store" | "provenance" | "transparency"
        ) || rel.starts_with("packages/")
            || rel.starts_with("store/")
            || rel.starts_with("provenance/")
            || rel.starts_with("transparency/");
        if !wanted {
            return git2::TreeWalkResult::Skip;
        }

        if entry.kind() == Some(git2::ObjectType::Blob) {
            if entry.filemode() == i32::from(git2::FileMode::Link) {
                walk_error = Some(anyhow::anyhow!(
                    "predecessor registry tree contains symlink at '{rel}'"
                ));
                return git2::TreeWalkResult::Abort;
            }
            let write_result = (|| -> Result<()> {
                let blob = repo.find_blob(entry.id())?;
                let target = dest.join(&rel);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&target, blob.content()).with_context(|| {
                    format!("writing extracted predecessor file {}", target.display())
                })?;
                Ok(())
            })();
            if let Err(err) = write_result {
                walk_error = Some(err);
                return git2::TreeWalkResult::Abort;
            }
        }
        git2::TreeWalkResult::Ok
    })?;
    if let Some(err) = walk_error {
        return Err(err);
    }
    Ok(())
}
