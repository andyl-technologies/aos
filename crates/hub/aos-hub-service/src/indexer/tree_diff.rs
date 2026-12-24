//! Incremental Git-tree diffing for registry indexing.
//!
//! When a registry already has a fresh index at `last_indexed_commit` with a
//! matching index schema version, [`load_registry_tree_incremental`] compares
//! the Git trees of the previously indexed commit and the new target commit.
//! Unchanged `packages/<bucket>` subtrees, unchanged `packages/<bucket>/*.toml`
//! blobs, unchanged `store/<shard>` subtrees/records, unchanged `images/*.json`
//! entries, and unchanged `containers/v1/index.json` blobs are skipped rather
//! than re-fetched and re-parsed from object storage.
//!
//! Any missing prior commit, malformed tree, or unexpected base-catalog
//! mismatch returns an error so the caller falls back cleanly and safely to a
//! full tree index.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use aos_registry_format::manifest::{
    KeysToml, PackageToml, RegistryRootConfig, package_name_bucket,
};
use aos_registry_format::object::{self, ObjectKind, Oid};
use aos_registry_format::store;
use futures_util::future::try_join_all;

use super::load::{
    LoadedContainerRelease, LoadedTree, MAX_CLOSURE_ENTRIES, MAX_PACKAGES,
    OBJECT_FETCH_CONCURRENCY, ObjectReader, enrich_packages_from_store, load_container_release,
    load_package_store_records, read_utf8_blob, required_package_store_hashes,
};

/// Result of diffing two committed Git trees (`base_commit` -> `target_commit`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GitTreeDiff {
    /// True when `base_commit` and `target_commit` point to the exact same root
    /// tree OID.
    pub identical_root_tree: bool,
    /// True when `registry.toml` changed or was added/removed.
    pub registry_toml_changed: bool,
    /// True when `keys.toml` changed or was added/removed.
    pub keys_toml_changed: bool,
    /// True when `closures/` subtree OID changed or was added/removed.
    pub closures_changed: bool,
    /// True when `containers/v1/index.json` changed or was added/removed.
    pub container_release_changed: bool,
    /// True when the entire `packages/` subtree OID is unchanged (and present).
    pub packages_tree_unchanged: bool,
    /// True when the target tree has a `packages/` directory.
    pub packages_tree_present: bool,
    /// `packages/<bucket>` subtrees whose Git tree OID matched verbatim.
    pub unchanged_package_buckets: BTreeSet<String>,
    /// Unchanged `(bucket, filename)` blobs inside modified package buckets.
    pub unchanged_package_files: BTreeSet<(String, String)>,
    /// Added or modified `(bucket, filename) -> blob OID` entries to fetch.
    pub changed_package_files: BTreeMap<(String, String), Oid>,
    /// Package buckets removed in `target_commit`.
    pub removed_package_buckets: BTreeSet<String>,
    /// Package files removed from modified buckets in `target_commit`.
    pub removed_package_files: BTreeSet<(String, String)>,
    /// Added or modified `images/*.json` entries (`path -> blob OID`).
    pub changed_images: BTreeMap<String, Oid>,
    /// Removed `images/*.json` paths.
    pub removed_images: BTreeSet<String>,
    /// True when `store/` subtree OID changed.
    pub store_changed: bool,
    /// True when `base_commit` lacked `store/` while `target_commit` has it.
    pub store_base_absent: bool,
    /// Added or modified store-path hashes under `store/<shard>/<hash>`.
    pub changed_store_hashes: BTreeSet<String>,
    /// Removed store-path hashes under modified `store/<shard>` trees.
    pub removed_store_hashes: BTreeSet<String>,
    /// Removed `store/<shard>` shard names.
    pub removed_store_shards: BTreeSet<String>,
}

/// Computes the Git tree diff between `base_commit` and `target_commit` while
/// skipping unchanged subtrees and never reading unchanged leaf blobs.
///
/// # Errors
///
/// Returns an error if either commit or any differing tree object is absent or
/// malformed, signaling callers to fall back to a full tree index.
pub(crate) async fn diff_commits(
    reader: &ObjectReader<'_>,
    base_commit: Oid,
    target_commit: Oid,
) -> Result<GitTreeDiff> {
    let base = reader
        .read_commit(base_commit)
        .await
        .with_context(|| format!("reading base commit {base_commit} for incremental tree diff"))?;
    let target = reader.read_commit(target_commit).await.with_context(|| {
        format!("reading target commit {target_commit} for incremental tree diff")
    })?;

    if base.tree == target.tree {
        let root_names = vec!["packages".to_string()];
        let target_root = reader.read_selected_tree(target.tree, &root_names).await?;
        let packages_present = target_root.contains_key("packages");
        return Ok(GitTreeDiff {
            identical_root_tree: true,
            packages_tree_unchanged: packages_present,
            packages_tree_present: packages_present,
            ..Default::default()
        });
    }

    let mut names = vec![
        "closures".to_string(),
        "containers".to_string(),
        "images".to_string(),
        "keys.toml".to_string(),
        "packages".to_string(),
        "registry.toml".to_string(),
        store::STORE_DIR.to_string(),
    ];
    names.sort_unstable();
    let base_root = reader.read_selected_tree(base.tree, &names).await?;
    let target_root = reader.read_selected_tree(target.tree, &names).await?;

    let mut diff = GitTreeDiff {
        registry_toml_changed: entry_oid(&base_root, "registry.toml")
            != entry_oid(&target_root, "registry.toml"),
        keys_toml_changed: entry_oid(&base_root, "keys.toml")
            != entry_oid(&target_root, "keys.toml"),
        closures_changed: entry_oid(&base_root, "closures") != entry_oid(&target_root, "closures"),
        packages_tree_present: target_root.contains_key("packages"),
        ..Default::default()
    };

    diff.container_release_changed =
        diff_container_release(reader, &base_root, &target_root).await?;
    diff_images_trees(reader, &base_root, &target_root, &mut diff).await?;
    diff_packages_trees(reader, &base_root, &target_root, &mut diff).await?;
    diff_store_trees(reader, &base_root, &target_root, &mut diff).await?;

    Ok(diff)
}

/// Loads `target_commit`'s registry tree incrementally by reusing unchanged
/// packages and store enrichments from `base_packages` (indexed at
/// `base_commit`).
///
/// # Errors
///
/// Returns an error if `base_commit` is missing, any tree diff step fails, or
/// the base package set does not match the unchanged entries in `base_commit`
/// — callers should catch errors from this path and fall back to a full tree
/// load.
pub(crate) async fn load_registry_tree_incremental(
    reader: &ObjectReader<'_>,
    base_commit: Oid,
    base_packages: &[PackageToml],
    target_commit: Oid,
    include_governance: bool,
) -> Result<(LoadedTree, GitTreeDiff)> {
    let diff = diff_commits(reader, base_commit, target_commit).await?;
    let commit = reader.read_commit(target_commit).await?;

    let mut names = vec!["containers", "packages", "registry.toml", store::STORE_DIR];
    if include_governance {
        names.extend(["closures", "keys.toml"]);
    }
    names.sort_unstable();
    let names = names.into_iter().map(str::to_string).collect::<Vec<_>>();
    let root_tree = reader.read_selected_tree(commit.tree, &names).await?;

    let root_toml = match root_tree.get("registry.toml") {
        Some(entry) => read_utf8_blob(reader, entry.oid, "registry.toml").await?,
        None => bail!("committed tree has no registry.toml"),
    };
    let root: RegistryRootConfig =
        toml::from_str(&root_toml).context("parsing committed registry.toml")?;

    let keys = match root_tree.get("keys.toml").filter(|_| include_governance) {
        Some(entry) => {
            let content = read_utf8_blob(reader, entry.oid, "keys.toml").await?;
            Some(toml::from_str::<KeysToml>(&content).context("parsing committed keys.toml")?)
        }
        None => None,
    };

    let mut packages = assemble_packages_incremental(reader, base_packages, &diff).await?;
    enrich_incremental_packages_from_store(reader, &root_tree, &diff, &mut packages).await?;

    let mut closures = BTreeMap::new();
    if include_governance
        && diff.closures_changed
        && let Some(closures_entry) = root_tree.get("closures")
    {
        let files = object::tree_map(
            &reader
                .read_kind(closures_entry.oid, ObjectKind::Tree)
                .await?,
        )?;
        let closure_files = files
            .values()
            .filter(|entry| !entry.is_tree())
            .collect::<Vec<_>>();
        for batch in closure_files.chunks(OBJECT_FETCH_CONCURRENCY) {
            let oids = batch.iter().map(|file| file.oid).collect::<Vec<_>>();
            reader.preload_objects(&oids).await?;
            for file in batch {
                let content = read_utf8_blob(reader, file.oid, &file.name).await?;
                for line in content.lines().filter(|l| !l.trim().is_empty()) {
                    if closures.len() >= MAX_CLOSURE_ENTRIES {
                        bail!(
                            "registry tree exceeds the {MAX_CLOSURE_ENTRIES}-entry closure \
                             cap; aborting index"
                        );
                    }
                    let mut parts = line.split_whitespace().map(str::to_string);
                    if let Some(head) = parts.next() {
                        closures.entry(head).or_insert_with(|| parts.collect());
                    }
                }
            }
        }
    }

    let container_release = load_container_release_if_present(reader, &root_tree).await?;

    Ok((
        LoadedTree {
            root,
            keys,
            packages,
            closures,
            container_release,
        },
        diff,
    ))
}

async fn assemble_packages_incremental(
    reader: &ObjectReader<'_>,
    base_packages: &[PackageToml],
    diff: &GitTreeDiff,
) -> Result<Vec<PackageToml>> {
    if !diff.packages_tree_present {
        return Ok(Vec::new());
    }
    if diff.packages_tree_unchanged {
        anyhow::ensure!(
            base_packages.len() <= MAX_PACKAGES,
            "registry tree exceeds the {MAX_PACKAGES}-package index cap; aborting index"
        );
        return Ok(base_packages.to_vec());
    }

    let mut base_by_key: BTreeMap<(String, String), &PackageToml> = BTreeMap::new();
    let mut base_by_bucket: BTreeMap<String, Vec<(String, &PackageToml)>> = BTreeMap::new();
    for package in base_packages {
        let bucket = package_name_bucket(&package.package.name);
        let file_name = format!("{}.toml", package.package.name);
        if base_by_key
            .insert((bucket.clone(), file_name.clone()), package)
            .is_some()
        {
            bail!(
                "base catalog contains duplicate package '{}'",
                package.package.name
            );
        }
        base_by_bucket
            .entry(bucket)
            .or_default()
            .push((file_name, package));
    }

    let changed_entries = diff
        .changed_package_files
        .iter()
        .map(|((bucket, file), oid)| (bucket.clone(), file.clone(), *oid))
        .collect::<Vec<_>>();
    let mut parsed_changed: BTreeMap<(String, String), PackageToml> = BTreeMap::new();
    for batch in changed_entries.chunks(OBJECT_FETCH_CONCURRENCY) {
        let oids = batch.iter().map(|(_, _, oid)| *oid).collect::<Vec<_>>();
        reader.preload_objects(&oids).await?;
        let loaded = try_join_all(batch.iter().map(|(bucket, file, oid)| async move {
            let pkg = reader.read_package(*oid, file).await?;
            Ok::<_, anyhow::Error>(((bucket.clone(), file.clone()), pkg))
        }))
        .await?;
        parsed_changed.extend(loaded);
    }

    // Reconstruct the target catalog in deterministic (bucket, filename) order,
    // matching `BTreeMap` iteration in a full tree walk.
    let mut assembled: BTreeMap<(String, String), PackageToml> = BTreeMap::new();

    for bucket in &diff.unchanged_package_buckets {
        anyhow::ensure!(
            bucket.len() == 1
                && bucket
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
            "non-canonical unchanged package bucket '{bucket}'; falling back to full index"
        );
        if let Some(entries) = base_by_bucket.get(bucket) {
            for (file_name, package) in entries {
                assembled.insert((bucket.clone(), file_name.clone()), (*package).clone());
            }
        }
    }

    for key in &diff.unchanged_package_files {
        let package = base_by_key.get(key).with_context(|| {
            format!(
                "base catalog is missing unchanged package {}/{}",
                key.0, key.1
            )
        })?;
        assembled.insert(key.clone(), (*package).clone());
    }

    for (key, package) in parsed_changed {
        assembled.insert(key, package);
    }

    anyhow::ensure!(
        assembled.len() <= MAX_PACKAGES,
        "registry tree exceeds the {MAX_PACKAGES}-package index cap; aborting index"
    );

    Ok(assembled.into_values().collect())
}

async fn enrich_incremental_packages_from_store(
    reader: &ObjectReader<'_>,
    root_tree: &BTreeMap<String, object::TreeEntry>,
    diff: &GitTreeDiff,
    packages: &mut [PackageToml],
) -> Result<()> {
    if !root_tree.contains_key(store::STORE_DIR) {
        return Ok(());
    }

    let changed_keys = &diff.changed_package_files;
    let mut indices_needing_enrichment = Vec::new();
    for (index, package) in packages.iter().enumerate() {
        let key = (
            package_name_bucket(&package.package.name),
            format!("{}.toml", package.package.name),
        );
        if changed_keys.contains_key(&key) || diff.store_base_absent {
            indices_needing_enrichment.push(index);
            continue;
        }
        if diff.store_changed {
            let hashes = required_package_store_hashes(std::slice::from_ref(package));
            let affected = hashes.iter().any(|hash| {
                diff.changed_store_hashes.contains(hash)
                    || diff.removed_store_hashes.contains(hash)
                    || store::shard(hash)
                        .ok()
                        .is_some_and(|shard| diff.removed_store_shards.contains(shard))
            });
            if affected {
                indices_needing_enrichment.push(index);
            }
        }
    }

    if indices_needing_enrichment.is_empty() {
        return Ok(());
    }

    let mut subset = indices_needing_enrichment
        .iter()
        .map(|&idx| packages[idx].clone())
        .collect::<Vec<_>>();
    if let Some(store_records) = load_package_store_records(reader, root_tree, &subset).await? {
        enrich_packages_from_store(&mut subset, &store_records)?;
        for (idx, enriched) in indices_needing_enrichment.into_iter().zip(subset) {
            packages[idx] = enriched;
        }
    }
    Ok(())
}

async fn load_container_release_if_present(
    reader: &ObjectReader<'_>,
    root_tree: &BTreeMap<String, object::TreeEntry>,
) -> Result<Option<LoadedContainerRelease>> {
    load_container_release(reader, root_tree).await
}

fn entry_oid(tree: &BTreeMap<String, object::TreeEntry>, name: &str) -> Option<Oid> {
    tree.get(name).map(|entry| entry.oid)
}

async fn diff_container_release(
    reader: &ObjectReader<'_>,
    base_root: &BTreeMap<String, object::TreeEntry>,
    target_root: &BTreeMap<String, object::TreeEntry>,
) -> Result<bool> {
    if entry_oid(base_root, "containers") == entry_oid(target_root, "containers") {
        return Ok(false);
    }
    let base_oid = container_index_blob_oid(reader, base_root).await?;
    let target_oid = container_index_blob_oid(reader, target_root).await?;
    Ok(base_oid != target_oid)
}

async fn container_index_blob_oid(
    reader: &ObjectReader<'_>,
    root_tree: &BTreeMap<String, object::TreeEntry>,
) -> Result<Option<Oid>> {
    let Some(containers_entry) = root_tree.get("containers") else {
        return Ok(None);
    };
    anyhow::ensure!(
        containers_entry.is_tree(),
        "committed containers entry is not a tree"
    );
    let containers = reader
        .read_selected_tree(containers_entry.oid, &["v1".into()])
        .await?;
    let Some(version_entry) = containers.get("v1") else {
        return Ok(None);
    };
    anyhow::ensure!(
        version_entry.is_tree(),
        "committed containers/v1 entry is not a tree"
    );
    let version = reader
        .read_selected_tree(version_entry.oid, &["index.json".into()])
        .await?;
    Ok(version.get("index.json").map(|entry| entry.oid))
}

async fn diff_images_trees(
    reader: &ObjectReader<'_>,
    base_root: &BTreeMap<String, object::TreeEntry>,
    target_root: &BTreeMap<String, object::TreeEntry>,
    diff: &mut GitTreeDiff,
) -> Result<()> {
    let base_entry = base_root.get("images");
    let target_entry = target_root.get("images");
    if base_entry.map(|e| e.oid) == target_entry.map(|e| e.oid) {
        return Ok(());
    }
    diff_json_subtree(
        reader,
        "images",
        base_entry.filter(|e| e.is_tree()).map(|e| e.oid),
        target_entry.filter(|e| e.is_tree()).map(|e| e.oid),
        &mut diff.changed_images,
        &mut diff.removed_images,
    )
    .await
}

fn diff_json_subtree<'a>(
    reader: &'a ObjectReader<'_>,
    prefix: &'a str,
    base_tree_oid: Option<Oid>,
    target_tree_oid: Option<Oid>,
    changed: &'a mut BTreeMap<String, Oid>,
    removed: &'a mut BTreeSet<String>,
) -> futures_util::future::BoxFuture<'a, Result<()>> {
    Box::pin(async move {
        if base_tree_oid == target_tree_oid {
            return Ok(());
        }
        let base_map = match base_tree_oid {
            Some(oid) => object::tree_map(&reader.read_kind(oid, ObjectKind::Tree).await?)?,
            None => BTreeMap::new(),
        };
        let target_map = match target_tree_oid {
            Some(oid) => object::tree_map(&reader.read_kind(oid, ObjectKind::Tree).await?)?,
            None => BTreeMap::new(),
        };

        for (name, target_entry) in &target_map {
            let path = format!("{prefix}/{name}");
            let base_entry = base_map.get(name);
            if base_entry
                .is_some_and(|b| b.oid == target_entry.oid && b.is_tree() == target_entry.is_tree())
            {
                continue;
            }
            if target_entry.is_tree() {
                diff_json_subtree(
                    reader,
                    &path,
                    base_entry.filter(|b| b.is_tree()).map(|b| b.oid),
                    Some(target_entry.oid),
                    changed,
                    removed,
                )
                .await?;
            } else if name.ends_with(".json") {
                changed.insert(path, target_entry.oid);
            }
        }

        for (name, base_entry) in &base_map {
            if target_map.contains_key(name) {
                continue;
            }
            let path = format!("{prefix}/{name}");
            if base_entry.is_tree() {
                diff_json_subtree(reader, &path, Some(base_entry.oid), None, changed, removed)
                    .await?;
            } else if name.ends_with(".json") {
                removed.insert(path);
            }
        }
        Ok(())
    })
}

async fn diff_packages_trees(
    reader: &ObjectReader<'_>,
    base_root: &BTreeMap<String, object::TreeEntry>,
    target_root: &BTreeMap<String, object::TreeEntry>,
    diff: &mut GitTreeDiff,
) -> Result<()> {
    let base_pkg = base_root.get("packages");
    let target_pkg = target_root.get("packages");
    if base_pkg.map(|e| e.oid) == target_pkg.map(|e| e.oid) {
        diff.packages_tree_unchanged = target_pkg.is_some();
        return Ok(());
    }

    let base_buckets = match base_pkg {
        Some(entry) if entry.is_tree() => {
            object::tree_map(&reader.read_kind(entry.oid, ObjectKind::Tree).await?)?
        }
        _ => BTreeMap::new(),
    };
    let target_buckets = match target_pkg {
        Some(entry) if entry.is_tree() => {
            object::tree_map(&reader.read_kind(entry.oid, ObjectKind::Tree).await?)?
        }
        _ => BTreeMap::new(),
    };

    let mut buckets_to_diff = Vec::new();
    for (bucket_name, target_bucket) in &target_buckets {
        if !target_bucket.is_tree() {
            continue;
        }
        match base_buckets.get(bucket_name) {
            Some(base_bucket) if base_bucket.is_tree() && base_bucket.oid == target_bucket.oid => {
                diff.unchanged_package_buckets.insert(bucket_name.clone());
            }
            base_bucket => {
                buckets_to_diff.push((
                    bucket_name.clone(),
                    base_bucket.filter(|b| b.is_tree()).map(|b| b.oid),
                    target_bucket.oid,
                ));
            }
        }
    }

    for (bucket_name, base_bucket) in &base_buckets {
        if base_bucket.is_tree() && !target_buckets.contains_key(bucket_name) {
            diff.removed_package_buckets.insert(bucket_name.clone());
        }
    }

    for batch in buckets_to_diff.chunks(OBJECT_FETCH_CONCURRENCY) {
        let mut oids = Vec::with_capacity(batch.len() * 2);
        for (_, base_oid, target_oid) in batch {
            if let Some(oid) = base_oid {
                oids.push(*oid);
            }
            oids.push(*target_oid);
        }
        reader.preload_objects(&oids).await?;
        let loaded = try_join_all(batch.iter().map(
            |(bucket_name, base_oid, target_oid)| async move {
                let base_files = match base_oid {
                    Some(oid) => {
                        object::tree_map(&reader.read_kind(*oid, ObjectKind::Tree).await?)?
                    }
                    None => BTreeMap::new(),
                };
                let target_files =
                    object::tree_map(&reader.read_kind(*target_oid, ObjectKind::Tree).await?)?;
                Ok::<_, anyhow::Error>((bucket_name.clone(), base_files, target_files))
            },
        ))
        .await?;

        for (bucket_name, base_files, target_files) in loaded {
            for (file_name, target_file) in &target_files {
                if !file_name.ends_with(".toml") || target_file.is_tree() {
                    continue;
                }
                if base_files
                    .get(file_name)
                    .is_some_and(|b| !b.is_tree() && b.oid == target_file.oid)
                {
                    diff.unchanged_package_files
                        .insert((bucket_name.clone(), file_name.clone()));
                } else {
                    diff.changed_package_files
                        .insert((bucket_name.clone(), file_name.clone()), target_file.oid);
                }
            }
            for (file_name, base_file) in &base_files {
                if file_name.ends_with(".toml")
                    && !base_file.is_tree()
                    && !target_files.contains_key(file_name)
                {
                    diff.removed_package_files
                        .insert((bucket_name.clone(), file_name.clone()));
                }
            }
        }
    }

    Ok(())
}

async fn diff_store_trees(
    reader: &ObjectReader<'_>,
    base_root: &BTreeMap<String, object::TreeEntry>,
    target_root: &BTreeMap<String, object::TreeEntry>,
    diff: &mut GitTreeDiff,
) -> Result<()> {
    let base_store = base_root.get(store::STORE_DIR);
    let target_store = target_root.get(store::STORE_DIR);
    if base_store.map(|e| e.oid) == target_store.map(|e| e.oid) {
        return Ok(());
    }
    diff.store_changed = true;
    let Some(target_entry) = target_store else {
        return Ok(());
    };
    anyhow::ensure!(
        target_entry.is_tree(),
        "committed store entry is not a tree"
    );
    let Some(base_entry) = base_store else {
        diff.store_base_absent = true;
        return Ok(());
    };
    anyhow::ensure!(base_entry.is_tree(), "base store entry is not a tree");

    let base_shards = object::tree_map(&reader.read_kind(base_entry.oid, ObjectKind::Tree).await?)?;
    let target_shards =
        object::tree_map(&reader.read_kind(target_entry.oid, ObjectKind::Tree).await?)?;

    let mut shards_to_diff = Vec::new();
    for (shard_name, target_shard) in &target_shards {
        if !target_shard.is_tree() {
            continue;
        }
        match base_shards.get(shard_name) {
            Some(base_shard) if base_shard.is_tree() && base_shard.oid == target_shard.oid => {}
            base_shard => {
                shards_to_diff.push((
                    shard_name.clone(),
                    base_shard.filter(|b| b.is_tree()).map(|b| b.oid),
                    target_shard.oid,
                ));
            }
        }
    }
    for (shard_name, base_shard) in &base_shards {
        if base_shard.is_tree() && !target_shards.contains_key(shard_name) {
            diff.removed_store_shards.insert(shard_name.clone());
        }
    }

    for batch in shards_to_diff.chunks(OBJECT_FETCH_CONCURRENCY) {
        let mut oids = Vec::with_capacity(batch.len() * 2);
        for (_, base_oid, target_oid) in batch {
            if let Some(oid) = base_oid {
                oids.push(*oid);
            }
            oids.push(*target_oid);
        }
        reader.preload_objects(&oids).await?;
        let loaded = try_join_all(batch.iter().map(
            |(shard_name, base_oid, target_oid)| async move {
                let base_files = match base_oid {
                    Some(oid) => {
                        object::tree_map(&reader.read_kind(*oid, ObjectKind::Tree).await?)?
                    }
                    None => BTreeMap::new(),
                };
                let target_files =
                    object::tree_map(&reader.read_kind(*target_oid, ObjectKind::Tree).await?)?;
                Ok::<_, anyhow::Error>((shard_name.clone(), base_files, target_files))
            },
        ))
        .await?;

        for (_shard_name, base_files, target_files) in loaded {
            for (hash, target_file) in &target_files {
                if target_file.is_tree() {
                    continue;
                }
                if !base_files
                    .get(hash)
                    .is_some_and(|b| !b.is_tree() && b.oid == target_file.oid)
                {
                    diff.changed_store_hashes.insert(hash.clone());
                }
            }
            for (hash, base_file) in &base_files {
                if !base_file.is_tree() && !target_files.contains_key(hash) {
                    diff.removed_store_hashes.insert(hash.clone());
                }
            }
        }
    }

    Ok(())
}
