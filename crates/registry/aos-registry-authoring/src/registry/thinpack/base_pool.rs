//! Reachability walks and candidate delta-base selection over Git trees.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};

/// Candidate bases considered per blob by the windowed strategy (same-path,
/// same-basename, and nearest-by-size neighbours).
const BASE_WINDOW: usize = 16;

/// Enumerate every object reachable from `commit`: the commit and its
/// ancestors, plus each commit's tree, subtrees, and blobs.
pub(super) fn reachable_from(
    repo: &git2::Repository,
    commit: git2::Oid,
) -> Result<HashSet<git2::Oid>> {
    let mut seen = HashSet::new();
    let mut revwalk = repo.revwalk().context("creating revwalk")?;
    revwalk.push(commit).context("seeding revwalk")?;
    for oid in revwalk {
        let commit_oid = oid?;
        seen.insert(commit_oid);
        let commit = repo
            .find_commit(commit_oid)
            .with_context(|| format!("reading commit {commit_oid}"))?;
        let tree = commit.tree().context("reading commit tree")?;
        collect_tree(repo, &tree, &mut seen)?;
    }
    Ok(seen)
}

/// Record every tree and blob OID reachable from `tree`.
fn collect_tree(
    repo: &git2::Repository,
    tree: &git2::Tree<'_>,
    seen: &mut HashSet<git2::Oid>,
) -> Result<()> {
    if !seen.insert(tree.id()) {
        return Ok(());
    }
    for entry in tree.iter() {
        match entry.kind() {
            Some(git2::ObjectType::Tree) => {
                let object = entry.to_object(repo)?;
                if let Some(subtree) = object.as_tree() {
                    collect_tree(repo, subtree, seen)?;
                }
            }
            Some(git2::ObjectType::Blob) => {
                seen.insert(entry.id());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Map each blob and tree (sub)object in `commit`'s tip tree to its path (the
/// root tree maps to the empty path), for choosing same-path delta bases. Trees
/// are included because directory listings change incrementally between releases
/// and delta well against the previous release's same-path tree.
pub(super) fn object_paths(
    repo: &git2::Repository,
    commit: git2::Oid,
) -> Result<HashMap<git2::Oid, String>> {
    let mut map = HashMap::new();
    let tree = repo.find_commit(commit)?.tree()?;
    map.insert(tree.id(), String::new());
    tree.walk(git2::TreeWalkMode::PreOrder, |root, entry| {
        if matches!(
            entry.kind(),
            Some(git2::ObjectType::Blob | git2::ObjectType::Tree)
        ) && let Ok(name) = entry.name()
        {
            map.insert(entry.id(), format!("{root}{name}"));
        }
        git2::TreeWalkResult::Ok
    })
    .context("walking tip tree")?;
    Ok(map)
}

/// Candidate delta-base pool: the blobs and trees in `from`'s tip tree,
/// indexed by path, basename, and size, so [`BasePool::select`] can offer a
/// bounded window of plausible bases per to-pack object.
pub(super) struct BasePool {
    by_path: HashMap<String, git2::Oid>,
    by_basename: HashMap<String, Vec<usize>>,
    /// `(oid, size)` for every candidate object.
    entries: Vec<(git2::Oid, usize)>,
    /// Indices into `entries`, sorted ascending by size.
    size_sorted: Vec<usize>,
}

impl BasePool {
    /// Returns the exact same-path base OID from `from`'s tip tree, if present.
    pub(super) fn same_path(&self, path: &str) -> Option<git2::Oid> {
        self.by_path.get(path).copied()
    }

    /// Candidate bases for an object at `path` of `size` bytes: the same-path
    /// object first (usually optimal), then same-basename and nearest-by-size
    /// neighbours, deduplicated and capped.
    pub(super) fn select(&self, path: &str, size: usize) -> Vec<git2::Oid> {
        let mut out: Vec<git2::Oid> = Vec::new();
        let mut seen: HashSet<git2::Oid> = HashSet::new();
        let push = |oid: git2::Oid, out: &mut Vec<git2::Oid>, seen: &mut HashSet<git2::Oid>| {
            if seen.insert(oid) {
                out.push(oid);
            }
        };

        if let Some(&oid) = self.by_path.get(path) {
            push(oid, &mut out, &mut seen);
        }
        if let Some(indices) = self.by_basename.get(basename(path)) {
            for &i in indices.iter().take(BASE_WINDOW) {
                push(self.entries[i].0, &mut out, &mut seen);
            }
        }
        let pivot = self
            .size_sorted
            .partition_point(|&i| self.entries[i].1 < size);
        let lo = pivot.saturating_sub(BASE_WINDOW);
        let hi = (pivot + BASE_WINDOW).min(self.size_sorted.len());
        for &i in &self.size_sorted[lo..hi] {
            push(self.entries[i].0, &mut out, &mut seen);
        }

        out.truncate(BASE_WINDOW * 2);
        out
    }
}

/// Build the [`BasePool`] from `from`'s tip tree, reading only object headers
/// (not bodies) for sizes.
pub(super) fn build_base_pool(repo: &git2::Repository, from: git2::Oid) -> Result<BasePool> {
    let odb = repo.odb().context("opening object database")?;
    let tree = repo.find_commit(from)?.tree()?;
    // (path, oid) for the root tree plus every blob and subtree.
    let mut objects: Vec<(String, git2::Oid)> = vec![(String::new(), tree.id())];
    tree.walk(git2::TreeWalkMode::PreOrder, |root, entry| {
        if matches!(
            entry.kind(),
            Some(git2::ObjectType::Blob | git2::ObjectType::Tree)
        ) && let Ok(name) = entry.name()
        {
            objects.push((format!("{root}{name}"), entry.id()));
        }
        git2::TreeWalkResult::Ok
    })
    .context("walking base tree")?;

    let mut by_path = HashMap::new();
    let mut by_basename: HashMap<String, Vec<usize>> = HashMap::new();
    let mut entries: Vec<(git2::Oid, usize)> = Vec::new();
    for (path, oid) in objects {
        let size = odb.read_header(oid).map(|(size, _)| size).unwrap_or(0);
        let index = entries.len();
        entries.push((oid, size));
        by_basename
            .entry(basename(&path).to_string())
            .or_default()
            .push(index);
        by_path.insert(path, oid);
    }
    let mut size_sorted: Vec<usize> = (0..entries.len()).collect();
    size_sorted.sort_by_key(|&i| entries[i].1);
    Ok(BasePool {
        by_path,
        by_basename,
        entries,
        size_sorted,
    })
}

/// The final path component of `path` (its basename).
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
