//! Target path resolution, bounded recipe reads, and verified atomic writes
//! for `aos maintain migrate`.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path};

use anyhow::{Context as _, Result, bail};
use ignore::WalkBuilder;

use super::{MAX_RECIPE_BYTES, ResolvedTarget};

pub(super) fn resolve_target(repo_root: &Path, target: &str) -> Result<ResolvedTarget> {
    if target.is_empty() {
        bail!("migration target must not be empty");
    }

    let canonical_root = repo_root
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo_root.display()))?;

    let is_path = target.ends_with(".nix") || target.contains('/');
    if is_path {
        let raw_path = Path::new(target);
        if raw_path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            bail!("target path must not contain parent traversal: {target:?}");
        }
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            canonical_root.join(raw_path)
        };
        if !candidate.is_file() {
            bail!("recipe file not found: {target}");
        }
        let canonical_file = candidate
            .canonicalize()
            .with_context(|| format!("canonicalizing recipe path {}", candidate.display()))?;
        let rel = canonical_file
            .strip_prefix(&canonical_root)
            .map_err(|_| anyhow::anyhow!("target path escapes repository root: {target}"))?;
        let relative = path_to_posix(rel)?;
        return Ok(ResolvedTarget {
            relative,
            absolute: canonical_file,
        });
    }

    if !target
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
    {
        bail!("invalid package attribute name: {target:?}");
    }

    let pkgs_dir = canonical_root.join("pkgs");
    if !pkgs_dir.is_dir() {
        bail!("repository lacks pkgs/ directory at {}", pkgs_dir.display());
    }

    let expected_name = format!("{target}.nix");
    let mut matches = Vec::new();
    for entry in WalkBuilder::new(&pkgs_dir)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false)
        .build()
    {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(rel_under_pkgs) = path.strip_prefix(&pkgs_dir) else {
            continue;
        };
        // Mirror pkgs/default.nix discovery rules: ignore `_`-prefixed helpers
        // and nested `default.nix`.
        if rel_under_pkgs.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(|name| name.starts_with('_'))
        }) {
            continue;
        }
        if path.file_name().and_then(|name| name.to_str()) == Some(expected_name.as_str()) {
            let rel = path
                .strip_prefix(&canonical_root)
                .map_err(|_| anyhow::anyhow!("matched recipe escaped repository root"))?;
            matches.push(ResolvedTarget {
                relative: path_to_posix(rel)?,
                absolute: path.to_path_buf(),
            });
        }
    }

    matches.sort_by(|left, right| left.relative.cmp(&right.relative));
    match matches.len() {
        0 => bail!("no package recipe found for attribute {target:?} under pkgs/"),
        1 => matches
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("matched recipe disappeared")),
        _ => {
            let paths = matches
                .iter()
                .map(|item| item.relative.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!("package attribute {target:?} matches multiple recipes: {paths}")
        }
    }
}

fn path_to_posix(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(segment) => {
                let text = segment
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path segment"))?;
                parts.push(text);
            }
            Component::CurDir => {}
            _ => bail!("non-normalized relative path: {}", path.display()),
        }
    }
    Ok(parts.join("/"))
}

pub(super) fn read_bounded_recipe(path: &Path) -> Result<String> {
    let max_bytes = usize::try_from(MAX_RECIPE_BYTES).unwrap_or(usize::MAX);
    aos_fs::read_regular_to_string(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(
        |error| match error {
            aos_fs::FsError::ExceedsLimit { .. } => anyhow::anyhow!(
                "recipe {} exceeds {MAX_RECIPE_BYTES}-byte safety bound",
                path.display()
            ),
            other => {
                anyhow::Error::new(other).context(format!("reading recipe {}", path.display()))
            }
        },
    )
}

pub(super) fn atomic_write_verified(path: &Path, formatted_source: &str) -> Result<()> {
    let reparsed = rnix::parse(formatted_source);
    if !reparsed.errors().is_empty() {
        bail!(
            "generated Nix for {} failed syntax round-trip verification",
            path.display()
        );
    }

    let original_mode = fs::metadata(path)
        .with_context(|| format!("reading permissions for {}", path.display()))?
        .permissions()
        .mode();
    aos_fs::write_atomic(
        path,
        formatted_source.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(original_mode & 0o7777),
    )
    .with_context(|| format!("atomically replacing {}", path.display()))?;
    Ok(())
}
