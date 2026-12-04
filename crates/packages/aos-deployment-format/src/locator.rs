//! Canonical Nix store locators used by deployment documents.
//!
//! A locator names one immutable `/nix/store/<hash>-<name>` root followed by
//! optional ordinary path components. Validation never accesses the filesystem.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

/// Separates a canonical store object root from its relative member suffix.
///
/// # Errors
/// Returns an error for an invalid store prefix, hash, object name, or suffix.
pub fn store_root_and_suffix(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let relative = path
        .strip_prefix("/nix/store")
        .with_context(|| format!("evaluator input {} is outside /nix/store", path.display()))?;
    let mut components = relative.components();
    let Some(std::path::Component::Normal(root_name)) = components.next() else {
        bail!("evaluator input has no valid store object component");
    };
    let root_name = root_name
        .to_str()
        .context("evaluator store object name is not UTF-8")?;
    let (hash, name) = root_name
        .split_at_checked(32)
        .and_then(|(hash, suffix)| suffix.strip_prefix('-').map(|name| (hash, name)))
        .context("evaluator input has a malformed store object name")?;
    ensure!(
        aos_core::nix_base32::is_store_hash(hash),
        "evaluator input has an invalid Nix store hash"
    );
    ensure!(
        aos_core::nix_base32::is_valid_store_name(name),
        "evaluator input has an invalid Nix store name"
    );

    let root = Path::new("/nix/store").join(root_name);
    let mut suffix = PathBuf::new();
    for component in components {
        let std::path::Component::Normal(component) = component else {
            bail!("evaluator input has a non-canonical store-path suffix");
        };
        suffix.push(component);
    }
    Ok((root, suffix))
}
