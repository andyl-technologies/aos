//! Immutable artifact resolution and bounded native loader execution.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Output;

use anyhow::{Context as _, Result, ensure};
use aos_activation::provider::{run_store_executable_in, validate_store_executable_path};
use serde::{Deserialize, Serialize};

const MAX_COMMAND_OUTPUT_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Executable {
    path: PathBuf,
}

impl Executable {
    pub(crate) fn from_process(immutable_root: &Path, loader_relpath: &str) -> Result<Self> {
        let current = std::env::current_exe().context("resolving handler executable")?;
        let package = current
            .parent()
            .and_then(Path::parent)
            .context("handler has no package root")?;
        let candidate = resolve_contained_path(
            package,
            loader_relpath,
            immutable_root,
            "loader executable",
        )?;
        let path = validate_store_executable_path(&candidate, immutable_root)?;
        Ok(Self { path })
    }

    #[allow(clippy::disallowed_methods)]
    pub(crate) fn run(
        &self,
        immutable_root: &Path,
        arguments: &[String],
        remaining_millis: u64,
        label: &str,
    ) -> Result<Output> {
        let arg_refs: Vec<&str> = arguments.iter().map(String::as_str).collect();
        run_store_executable_in(
            immutable_root,
            &self.path,
            &arg_refs,
            None,
            remaining_millis,
            MAX_COMMAND_OUTPUT_BYTES,
            MAX_COMMAND_OUTPUT_BYTES,
        )
        .with_context(|| format!("running {label} loader"))
    }
}

pub(crate) fn resolve_artifact_path(reference: &str, immutable_root: &Path) -> Result<PathBuf> {
    let path = Path::new(reference);
    let relative = path
        .strip_prefix(immutable_root)
        .context("policy is outside immutable store")?;
    let mut components = relative.components();
    let package = components.next().context("policy has no package root")?;
    ensure!(
        matches!(package, Component::Normal(_)),
        "invalid package root"
    );
    let root = immutable_root.join(package.as_os_str());
    let relative = components
        .as_path()
        .to_str()
        .context("non-UTF8 artifact path")?;
    let path = resolve_contained_path(&root, relative, immutable_root, "policy artifact")?;
    ensure!(path.is_file(), "policy artifact is not a regular file");
    Ok(path)
}

fn resolve_contained_path(
    root: &Path,
    relative: &str,
    immutable_root: &Path,
    label: &str,
) -> Result<PathBuf> {
    ensure!(
        root.is_absolute() && root.starts_with(immutable_root),
        "{label} is outside immutable root"
    );
    let relative_path = Path::new(relative);
    ensure!(
        !relative.is_empty()
            && relative_path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "{label} path is not normalized"
    );
    let canonical_root = fs::canonicalize(root)?;
    ensure!(
        canonical_root.starts_with(fs::canonicalize(immutable_root)?),
        "{label} package escapes immutable root"
    );
    let canonical = fs::canonicalize(root.join(relative))?;
    ensure!(
        canonical.starts_with(canonical_root),
        "{label} escapes its artifact"
    );
    Ok(canonical)
}

pub(crate) fn path_text<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    path.to_str()
        .with_context(|| format!("{label} path is not UTF-8"))
}
