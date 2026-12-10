//! Validates pinned executables inside their exact immutable package roots.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

/// Validates one exact executable path from an immutable package output.
///
/// # Errors
/// Returns an error for a non-normalized path, a target outside its selected
/// store root, a missing or non-executable file, or a filesystem read failure.
pub fn validate_store_executable(path: &Path, label: &str) -> Result<PathBuf> {
    aos_proc::validate_store_executable(path)
        .with_context(|| format!("validating {label}"))
}
