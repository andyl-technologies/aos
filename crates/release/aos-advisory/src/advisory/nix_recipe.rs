//! Minimal Nix expression parsers for reading package versions and declared
//! security backport patches from repository `.nix` recipes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_fs::RegularReadOptions;
use regex::Regex;

use super::inventory::{
    normalize_lexical, resolve_repo_relative_path, verify_repo_contained_components,
};

/// Upper bound on repository `.nix` recipe files read for version and backport inspection.
const MAX_NIX_RECIPE_BYTES: usize = 4 * 1024 * 1024;

/// One backport patch entry parsed from a Nix package recipe.
#[derive(Clone, Debug)]
pub struct RecipeBackport {
    pub file: PathBuf,
    pub relative_path: String,
    pub sha256: Option<String>,
}

pub(crate) fn read_nix_literal_version(
    repo: &Path,
    relative_path: &str,
    field: &str,
    occurrence: usize,
) -> Result<(String, PathBuf)> {
    if occurrence == 0 {
        bail!("native component {relative_path}.occurrence must be positive");
    }
    let source_path = resolve_repo_relative_path(
        repo,
        relative_path,
        &format!("native component {relative_path}.path"),
    )?;
    let source = aos_fs::read_regular_to_string(
        &source_path,
        RegularReadOptions::nofollow(MAX_NIX_RECIPE_BYTES),
    )
    .with_context(|| format!("reading Nix recipe {}", source_path.display()))?;
    let pattern = Regex::new(&format!(
        r#"(?m)^\s*{}\s*=\s*"([^"]+)";"#,
        regex::escape(field)
    ))
    .context("compiling Nix field regex")?;
    let matches = pattern
        .captures_iter(&source)
        .filter_map(|capture| capture.get(1).map(|m| m.as_str().to_string()))
        .collect::<Vec<_>>();
    if let Some(version) = matches.get(occurrence - 1) {
        Ok((version.clone(), source_path))
    } else {
        bail!(
            "{} has no {field:?} string assignment at occurrence {occurrence}",
            source_path.display()
        )
    }
}

fn nix_attr_single_key(entry: &rnix::types::KeyValue) -> Option<String> {
    use rnix::types::{TokenWrapper as _, TypedNode as _};
    let key = entry.key()?;
    let mut parts = key.path();
    let first = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    rnix::types::Ident::cast(first).map(|ident| ident.as_str().to_string())
}

fn nix_string_literal(node: &rnix::SyntaxNode) -> Option<String> {
    use rnix::types::TypedNode as _;
    let string = rnix::types::Str::cast(node.clone())?;
    match string.parts().as_slice() {
        [rnix::StrPart::Literal(value)] => Some(value.to_string()),
        _ => None,
    }
}

fn nix_path_literal(node: &rnix::SyntaxNode) -> Option<String> {
    if node.kind() != rnix::SyntaxKind::NODE_LITERAL {
        return None;
    }
    let token = node.first_token()?;
    if token.kind() != rnix::SyntaxKind::TOKEN_PATH {
        return None;
    }
    let text = token.text().trim();
    if text.starts_with("./") || text.starts_with("../") {
        Some(text.to_string())
    } else {
        None
    }
}

pub(crate) fn parse_nix_backports(
    recipe_path: &Path,
    repo: &Path,
) -> Result<BTreeMap<String, RecipeBackport>> {
    use rnix::types::{EntryHolder as _, TypedNode as _};

    let source = aos_fs::read_regular_to_string(
        recipe_path,
        RegularReadOptions::nofollow(MAX_NIX_RECIPE_BYTES),
    )
    .with_context(|| format!("reading Nix recipe {}", recipe_path.display()))?;
    let canonical_repo = repo
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo.display()))?;
    let recipe_dir = recipe_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "Nix recipe {} has no parent directory",
            recipe_path.display()
        )
    })?;
    let canonical_recipe_dir = recipe_dir.canonicalize().with_context(|| {
        format!(
            "canonicalizing Nix recipe directory {}",
            recipe_dir.display()
        )
    })?;
    if !canonical_recipe_dir.starts_with(&canonical_repo) {
        bail!(
            "Nix recipe {} escapes repository root",
            recipe_path.display()
        );
    }

    let parsed = rnix::parse(&source);
    let mut backports = BTreeMap::new();

    for node in parsed.node().descendants() {
        let Some(set) = rnix::types::AttrSet::cast(node) else {
            continue;
        };

        let mut identity = None;
        let mut raw_file = None;
        let mut sha256 = None;

        for entry in set.entries() {
            let Some(key) = nix_attr_single_key(&entry) else {
                continue;
            };
            let Some(value) = entry.value() else {
                continue;
            };
            match key.as_str() {
                "identity" => identity = nix_string_literal(&value),
                "file" => raw_file = nix_path_literal(&value),
                "sha256" => sha256 = nix_string_literal(&value),
                _ => {}
            }
        }

        let (Some(identity), Some(raw_file)) = (identity, raw_file) else {
            continue;
        };

        let lexically_resolved = normalize_lexical(&canonical_recipe_dir.join(&raw_file));
        let Ok(repo_relative) = lexically_resolved.strip_prefix(&canonical_repo) else {
            bail!(
                "{} backport {identity} escapes repository root: {raw_file:?}",
                recipe_path.display()
            );
        };
        let resolved = verify_repo_contained_components(
            &canonical_repo,
            repo_relative,
            &format!("{} backport {identity}", recipe_path.display()),
            &raw_file,
        )?;
        let relative_path = resolved
            .strip_prefix(&canonical_repo)
            .or_else(|_| resolved.strip_prefix(repo))
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| raw_file.clone());

        backports.insert(
            identity,
            RecipeBackport {
                file: resolved,
                relative_path,
                sha256,
            },
        );
    }

    Ok(backports)
}
