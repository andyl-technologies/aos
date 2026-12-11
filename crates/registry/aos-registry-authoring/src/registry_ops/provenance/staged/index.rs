//! Safe Git index and tree file readers for staged provenance checks.

use std::path::Path;

use anyhow::Result;

use crate::registry_ops::git::{
    index_files_with_prefix, read_tree_or_index_blob, tree_files_with_prefix,
};
use crate::registry_ops::provenance::statement::{
    ensure_safe_git_index_path, ensure_safe_git_jsonl_index_path,
};

pub(super) fn git_index_file_bytes(dir: &Path, path: &str) -> Result<Option<Vec<u8>>> {
    ensure_safe_git_jsonl_index_path(path)?;
    git_index_safe_file_bytes(dir, path)
}

pub(super) fn git_index_safe_file_bytes(dir: &Path, path: &str) -> Result<Option<Vec<u8>>> {
    ensure_safe_git_index_path(path)?;
    git_tree_file_bytes(dir, "", path)
}

pub(in crate::registry_ops) fn git_tree_file_bytes(
    dir: &Path,
    treeish: &str,
    path: &str,
) -> Result<Option<Vec<u8>>> {
    read_tree_or_index_blob(dir, treeish, path)
}

pub(super) fn git_ls_files(dir: &Path, pathspec: &str) -> Result<Vec<String>> {
    index_files_with_prefix(dir, pathspec)
}

pub(super) fn git_ls_tree_files(dir: &Path, treeish: &str, pathspec: &str) -> Result<Vec<String>> {
    tree_files_with_prefix(dir, treeish, pathspec)
}
