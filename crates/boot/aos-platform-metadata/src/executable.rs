//! Exact executable references supplied by the authenticated ability plan.

use std::path::{Path, PathBuf};

use anyhow::Result;

/// Resolves a native executable input inside the immutable package store.
///
/// # Errors
///
/// Returns an error when the path is not normalized, escapes its selected
/// package output, or is not an executable regular file.
pub fn resolve_executable(value: &str) -> Result<PathBuf> {
    aos_nix::executable::validate_store_executable(Path::new(value), "native tool")
}
