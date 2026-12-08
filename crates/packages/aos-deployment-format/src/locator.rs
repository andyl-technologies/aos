//! Canonical Nix store locators used by deployment documents.
//!
//! A locator names one immutable `/nix/store/<hash>-<name>` root followed by
//! optional ordinary path components. Validation never accesses the filesystem.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use aos_core::store_path::StorePathRef;

/// Separates a canonical store object root from its relative member suffix.
///
/// # Errors
/// Returns an error for an invalid store prefix, hash, object name, or suffix.
pub fn store_root_and_suffix(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let text = path
        .to_str()
        .context("evaluator store path is not UTF-8")?;
    let parsed = StorePathRef::parse_root_or_subpath(text)
        .with_context(|| format!("evaluator input {} is not a canonical /nix/store path", path.display()))?;
    let root = Path::new(parsed.store_dir).join(format!("{}-{}", parsed.hash, parsed.name));
    let suffix = parsed.subpath.map_or_else(PathBuf::new, PathBuf::from);
    Ok((root, suffix))
}
