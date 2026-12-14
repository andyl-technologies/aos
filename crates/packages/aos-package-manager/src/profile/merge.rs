//! The merged FHS symlink tree of a generation.
//!
//! Installed packages live as isolated store paths; this module gives a
//! generation a conventional Unix layout by merging each package's `bin/`,
//! `lib/`, `share/`, `etc/`, ... contents into `gen-N/<dir>/` as symlinks
//! pointing back into the store. The profile's `current` symlink then makes
//! e.g. `current/bin` a stable PATH entry across generation switches.
//!
//! Real directories are merged recursively so documentation, locale data,
//! completion scripts, and development metadata from different packages coexist.
//! Package symlinks remain leaves and are never traversed during the merge.
//!
//! When packages provide conflicting leaves or incompatible entries at the
//! same relative path, the later entry in the ordered store-path slice wins;
//! every such collision is reported as a
//! [`FileConflict`] and a printed warning.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::Generation;
use super::meta::read_generation_meta;
use aos_cli_ui::output::Printer;

/// Top-level FHS directories merged from store paths.
const MERGE_DIRS: &[&str] = &["bin", "sbin", "lib", "lib64", "include", "share", "etc"];

/// One scanned directory or leaf within a package's FHS tree.
struct StoreEntry {
    source: PathBuf,
    directory: bool,
}

/// One selected provider for a relative profile path.
struct MergedEntry {
    package: String,
    entry: StoreEntry,
}

/// Directories in the generation root that belong to the profile bookkeeping
/// rather than the FHS merge tree.  `clear_fhs_tree` preserves these.
const PRESERVED_DIRS: &[&str] = &["usr", "src", "meta"];

/// Result of building the FHS merge tree.
pub struct MergeResult {
    /// Number of symlinks created in the generation.
    pub symlinks_created: usize,
    /// Every relative path provided by more than one package.
    pub conflicts: Vec<FileConflict>,
}

/// A path conflict where two packages provide incompatible entries.
pub struct FileConflict {
    /// The contested relative path (e.g. `bin/python3`).
    pub path: String,
    /// Readable package name and version whose entry was selected.
    pub winner: String,
    /// Readable package name and version whose entry was shadowed.
    pub loser: String,
}

// Public API

/// Build the merged FHS tree for all roots in a generation.
///
/// Profile generations carry metadata for every APM-managed root. Automatic
/// dependency roots are merged first and explicit roots are merged last, so a
/// directly requested package owns conflicting executable names over an
/// automatic dependency with the same files.
///
/// # Errors
///
/// Returns an error if roots or generation metadata cannot be read, or if the
/// underlying FHS tree cannot be built.
pub fn build_generation_fhs_tree(
    generation: &Generation,
    printer: &Printer,
) -> Result<MergeResult> {
    let roots = ordered_generation_roots(generation)?;
    build_fhs_tree(generation, &roots, printer)
}

/// Build the merged FHS tree for a generation.
///
/// For each store path rooted in `gen-N/usr/`:
///   1. Recursively scan real directories under each `MERGE_DIR`
///   2. Create symlinks in `gen-N/{dir}/{filename}` -> `store_path/{dir}/{filename}`
///
/// File conflicts (same relative path from multiple packages): last-in-list
/// wins.  A warning is printed for every conflict.
///
/// `store_paths` is an ordered slice -- later entries take priority.
///
/// # Errors
///
/// Returns an error if generation metadata cannot be read, a store path cannot
/// be scanned, or a symlink (or its parent directory) cannot be created.
pub fn build_fhs_tree(
    generation: &Generation,
    store_paths: &[(String, PathBuf)],
    printer: &Printer,
) -> Result<MergeResult> {
    let mut merged: BTreeMap<String, MergedEntry> = BTreeMap::new();
    let mut conflicts = Vec::new();

    for (package_id, store_path) in store_paths {
        let package = package_label(generation, package_id, store_path)?;
        let entries = scan_store_path(store_path)
            .with_context(|| format!("scanning store path {}", store_path.display()))?;

        // Parent directories precede children. A directory replacing a leaf
        // removes that obstruction before any descendants are considered.
        for (relative_path, entry) in entries {
            if let Some(previous) = merged.get(&relative_path)
                && !(previous.entry.directory && entry.directory)
            {
                conflicts.push(FileConflict {
                    path: relative_path.clone(),
                    loser: previous.package.clone(),
                    winner: package.clone(),
                });
                printer.warning(&format!(
                    "path conflict at {relative_path}: using {package}; shadows {}",
                    previous.package,
                ));
            }

            if !entry.directory {
                // A later leaf replaces the complete earlier subtree. This
                // also prevents writing through a selected directory symlink.
                let prefix = format!("{relative_path}/");
                merged.retain(|path, _| !path.starts_with(&prefix));
            }
            merged.insert(
                relative_path,
                MergedEntry {
                    package: package.clone(),
                    entry,
                },
            );
        }
    }

    // Rebuild only after all package trees have been read successfully. An
    // existing shallow-directory link must not redirect writes into the store.
    clear_fhs_tree(generation)?;
    let mut symlinks_created = 0;

    for (relative_path, selected) in merged {
        if selected.entry.directory {
            let directory = generation.path.join(&relative_path);
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("creating profile directory {}", directory.display()))?;
        } else {
            create_fhs_symlink(&generation.path, &relative_path, &selected.entry.source)?;
            symlinks_created += 1;
        }
    }

    Ok(MergeResult {
        symlinks_created,
        conflicts,
    })
}

/// Prefer recorded package identity; legacy roots retain the readable store name.
fn package_label(generation: &Generation, hash: &str, store_path: &Path) -> Result<String> {
    if let Some(apm) = read_generation_meta(generation, hash)?.and_then(|meta| meta.apm) {
        return Ok(format!(
            "{} {} [registry: {}]",
            apm.name, apm.version, apm.registry
        ));
    }

    let store_name = store_path.file_name().and_then(|name| name.to_str());
    let label = store_name
        .and_then(|name| name.strip_prefix(hash))
        .and_then(|suffix| suffix.strip_prefix('-'))
        .filter(|name| !name.is_empty())
        .unwrap_or(hash);

    Ok(label.to_string())
}

/// Return generation roots in merge order.
///
/// Later roots win file conflicts. Non-APM and metadata-less roots are treated
/// like explicit roots to avoid demoting legacy profile entries.
fn ordered_generation_roots(generation: &Generation) -> Result<Vec<(String, PathBuf)>> {
    let mut roots = Vec::new();

    for (hash, path) in generation.roots()? {
        let priority = match read_generation_meta(generation, &hash)? {
            Some(meta) => match meta.apm {
                Some(apm) if !apm.explicit => 0_u8,
                _ => 1_u8,
            },
            None => 1_u8,
        };
        roots.push((priority, hash, path));
    }

    roots.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    Ok(roots
        .into_iter()
        .map(|(_priority, hash, path)| (hash, path))
        .collect())
}

/// Remove the FHS tree (all merged symlink directories) from a generation.
///
/// Preserves the `usr/`, `src/`, and `meta/` bookkeeping directories that hold
/// GC roots, source roots, and per-generation package metadata.
///
/// # Errors
///
/// Returns an error if the generation directory cannot be read or an entry
/// cannot be removed.
pub fn clear_fhs_tree(generation: &Generation) -> Result<()> {
    let entries = std::fs::read_dir(&generation.path)
        .with_context(|| format!("reading generation directory {}", generation.path.display()))?;

    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Skip preserved bookkeeping directories.
        if PRESERVED_DIRS.contains(&name_str.as_ref()) {
            continue;
        }

        let ft = entry
            .file_type()
            .with_context(|| format!("reading file type of {}", entry.path().display()))?;

        if ft.is_dir() {
            std::fs::remove_dir_all(entry.path())
                .with_context(|| format!("removing FHS directory {}", entry.path().display()))?;
        } else if ft.is_symlink() || ft.is_file() {
            std::fs::remove_file(entry.path())
                .with_context(|| format!("removing FHS entry {}", entry.path().display()))?;
        }
    }

    Ok(())
}

// Internal helpers

/// Scans package trees without following child symlinks.
fn scan_store_path(store_path: &Path) -> Result<BTreeMap<String, StoreEntry>> {
    let mut entries = BTreeMap::new();

    for &merge_directory in MERGE_DIRS {
        let source = store_path.join(merge_directory);
        if source.is_dir() {
            scan_directory(&source, merge_directory, &mut entries)?;
        }
    }

    Ok(entries)
}

/// Records real directory children and recurses only into those directories.
fn scan_directory(
    source: &Path,
    relative_directory: &str,
    entries: &mut BTreeMap<String, StoreEntry>,
) -> Result<()> {
    for child in std::fs::read_dir(source)
        .with_context(|| format!("reading directory {}", source.display()))?
    {
        let child = child?;
        let name = child.file_name();
        let name = name.to_str().with_context(|| {
            format!(
                "package profile path is not UTF-8: {}",
                child.path().display()
            )
        })?;
        let relative_path = format!("{relative_directory}/{name}");
        let directory = child.file_type()?.is_dir();
        let source = child.path();
        entries.insert(
            relative_path.clone(),
            StoreEntry {
                source: source.clone(),
                directory,
            },
        );

        if directory {
            scan_directory(&source, &relative_path, entries)?;
        }
    }

    Ok(())
}

/// Create a single FHS symlink atomically.
///
/// Creates the parent directory if it does not exist, then creates:
///   `gen_dir/{rel_path}` -> `target`
fn create_fhs_symlink(gen_dir: &Path, rel_path: &str, target: &Path) -> Result<()> {
    use std::os::unix::fs::symlink;

    let link_path = gen_dir.join(rel_path);

    // Ensure the parent directory exists.
    if let Some(parent) = link_path.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }

    // Remove a pre-existing symlink/file at this path (from a previous merge).
    if link_path.symlink_metadata().is_ok() {
        std::fs::remove_file(&link_path)
            .with_context(|| format!("removing existing entry {}", link_path.display()))?;
    }

    symlink(target, &link_path)
        .with_context(|| format!("symlinking {} -> {}", link_path.display(), target.display(),))?;

    Ok(())
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;
