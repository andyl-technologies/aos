//! Nix AST extraction of recipe structure, `version`, and `src = fetchurl` bindings.

use anyhow::Result;
use rnix::types::{
    Apply, AttrSet, KeyValue, Lambda, LetIn, Pattern, Root, TypedNode as _, Wrapper as _,
};

use super::super::ast::{
    ExtractedFetchurl, extract_fetchurl, find_direct_entry, find_let_entry,
    find_mk_derivation_calls, has_direct_inherit, string_literal,
};
use super::super::{HelperKind, InspectionOutcome, UNSUPPORTED_FETCHERS};

pub(super) struct ExtractedRecipe {
    pub(super) pattern: Pattern,
    pub(super) body: rnix::SyntaxNode,
    pub(super) let_in: Option<LetIn>,
    pub(super) drv_set: AttrSet,
    pub(super) version: String,
    pub(super) version_in_let: bool,
    pub(super) version_entry_node: KeyValue,
    pub(super) src_entry: KeyValue,
    pub(super) src_is_in_let: bool,
    pub(super) fetchurl_apply: Apply,
    pub(super) extracted_fetch: ExtractedFetchurl,
}

pub(super) fn detect_existing_upstream_helper(
    root: &rnix::SyntaxNode,
) -> Option<InspectionOutcome> {
    for apply in root.descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        match lambda.to_string().trim() {
            "mkUpstream" => {
                return Some(InspectionOutcome::AlreadyMigrated {
                    helper: HelperKind::MkUpstream,
                });
            }
            "mkGithubUpstream" => {
                return Some(InspectionOutcome::AlreadyMigrated {
                    helper: HelperKind::MkGithubUpstream,
                });
            }
            "mkManualUpstream" => {
                return Some(InspectionOutcome::Unsupported(
                    "recipe already declares mkManualUpstream; migrate manually to opt into automated discovery"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }
    None
}

pub(super) fn collect_single_fetchurl(
    root: &rnix::SyntaxNode,
) -> std::result::Result<Apply, String> {
    // Refuse recipes with fetchgit or derived fixed-output artifact fetchers so
    // we never silently drop declared fixed-output associations.
    let mut fetchurl_calls = Vec::new();
    for apply in root.descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        let callee = lambda.to_string();
        let callee = callee.trim();
        if callee == "fetchgit" || callee.ends_with(".fetchgit") {
            return Err(
                "recipe uses fetchgit; mkUpstream currently only supports fetchurl sources"
                    .to_string(),
            );
        }
        if UNSUPPORTED_FETCHERS
            .iter()
            .any(|name| callee == *name || callee.ends_with(&format!(".{name}")))
        {
            return Err(format!(
                "recipe uses derived fixed-output materializer `{callee}`; declare artifact slots manually"
            ));
        }
        if callee == "fetchurl" {
            fetchurl_calls.push(apply);
        }
    }

    match fetchurl_calls.len() {
        0 => Err("recipe contains no `fetchurl` call to migrate".to_string()),
        1 => fetchurl_calls
            .into_iter()
            .next()
            .ok_or_else(|| "recipe contains no `fetchurl` call".to_string()),
        count => Err(format!(
            "recipe contains {count} `fetchurl` calls; multi-source recipes require manual migration"
        )),
    }
}

pub(super) fn extract_recipe_structure(
    root_node: rnix::SyntaxNode,
    fetchurl_apply: Apply,
) -> Result<std::result::Result<ExtractedRecipe, String>> {
    let root = Root::cast(root_node)
        .ok_or_else(|| anyhow::anyhow!("parsed Nix document lacked a root node"))?;
    let Some(root_expr) = root.inner() else {
        return Ok(Err("recipe is empty".to_string()));
    };
    let Some(lambda) = Lambda::cast(root_expr) else {
        return Ok(Err("recipe root must be a `{ ... }:` function".to_string()));
    };
    let Some(pattern) = lambda.arg().and_then(Pattern::cast) else {
        return Ok(Err(
            "recipe function must accept an attribute-set pattern `{ ... }:`".to_string(),
        ));
    };
    let Some(body) = lambda.body() else {
        return Ok(Err("recipe function has no body".to_string()));
    };

    let let_in = LetIn::cast(body.clone());
    let drv_region = match &let_in {
        Some(let_expr) => let_expr
            .body()
            .ok_or_else(|| anyhow::anyhow!("let-expression lacks a body"))?,
        None => body.clone(),
    };

    let mk_derivations = find_mk_derivation_calls(&drv_region);
    if mk_derivations.len() != 1 {
        return Ok(Err(format!(
            "expected exactly one `mkDerivation {{ ... }}` call in recipe body, found {}",
            mk_derivations.len()
        )));
    }
    let drv_set = mk_derivations
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("mkDerivation call disappeared"))?;

    if find_direct_entry(&drv_set, "update").is_some() || has_direct_inherit(&drv_set, "update") {
        return Ok(Err(
            "mkDerivation already declares an `update` attribute".to_string()
        ));
    }

    let (version, version_in_let, version_entry_node) =
        match extract_version_binding(let_in.as_ref(), &drv_set) {
            Ok(found) => found,
            Err(reason) => return Ok(Err(reason)),
        };

    let (src_entry, src_is_in_let, extracted_fetch) =
        match extract_src_binding(let_in.as_ref(), &drv_set, &fetchurl_apply, &version) {
            Ok(found) => found,
            Err(reason) => return Ok(Err(reason)),
        };

    Ok(Ok(ExtractedRecipe {
        pattern,
        body,
        let_in,
        drv_set,
        version,
        version_in_let,
        version_entry_node,
        src_entry,
        src_is_in_let,
        fetchurl_apply,
        extracted_fetch,
    }))
}

fn extract_version_binding(
    let_in: Option<&LetIn>,
    drv_set: &AttrSet,
) -> std::result::Result<(String, bool, KeyValue), String> {
    // Locate the literal `version` binding (prefer `let`, fall back to `mkDerivation`).
    let let_version_entry = let_in.and_then(|let_expr| find_let_entry(let_expr, "version"));
    let drv_version_entry = find_direct_entry(drv_set, "version");

    let (version, version_in_let, version_entry_node) =
        match (&let_version_entry, &drv_version_entry) {
            (Some(entry), _) => {
                let Some(val) = entry.value().and_then(|node| string_literal(&node)) else {
                    return Err(
                        "`version` in `let` block is not a plain string literal".to_string()
                    );
                };
                (val, true, entry.clone())
            }
            (None, Some(entry)) => {
                let Some(val) = entry.value().and_then(|node| string_literal(&node)) else {
                    return Err(
                        "`version` in `mkDerivation` is not a plain string literal".to_string()
                    );
                };
                (val, false, entry.clone())
            }
            (None, None) => {
                return Err(
                    "recipe does not declare a literal `version = \"...\"` binding".to_string(),
                );
            }
        };

    if version.is_empty() {
        return Err("recipe declares an empty `version` literal".to_string());
    }

    Ok((version, version_in_let, version_entry_node))
}

fn extract_src_binding(
    let_in: Option<&LetIn>,
    drv_set: &AttrSet,
    fetchurl_apply: &Apply,
    version: &str,
) -> std::result::Result<(KeyValue, bool, ExtractedFetchurl), String> {
    let src_in_drv = find_direct_entry(drv_set, "src");
    let src_in_let = let_in.and_then(|let_expr| find_let_entry(let_expr, "src"));
    let Some(fetchurl_set) = fetchurl_apply.value().and_then(AttrSet::cast) else {
        return Err("`fetchurl` argument must be a literal attribute set".to_string());
    };

    let (src_entry, src_is_in_let) = if let Some(entry) = &src_in_drv
        && entry
            .value()
            .is_some_and(|node| node.text_range() == fetchurl_apply.node().text_range())
    {
        (entry.clone(), false)
    } else if let Some(entry) = &src_in_let
        && entry
            .value()
            .is_some_and(|node| node.text_range() == fetchurl_apply.node().text_range())
    {
        (entry.clone(), true)
    } else {
        return Err(
            "`fetchurl` call is not directly bound to `src = fetchurl { ... };`".to_string(),
        );
    };

    let extracted_fetch = extract_fetchurl(&fetchurl_set, version)?;
    Ok((src_entry, src_is_in_let, extracted_fetch))
}
