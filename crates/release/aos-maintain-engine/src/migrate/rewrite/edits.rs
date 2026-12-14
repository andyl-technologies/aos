//! Byte-range Nix source edit construction for migrating `fetchurl` recipes.

use anyhow::Result;
use rnix::types::{Pattern, TokenWrapper as _, TypedNode as _};

use super::super::HelperKind;
use super::super::ast::{
    find_attrset_insert_offset, find_direct_inherit_entry, find_let_body_insert_offset,
    is_ident_used_outside, nix_string,
};
use super::extract::ExtractedRecipe;

pub(super) fn build_migration_edits(
    source: &str,
    recipe: &ExtractedRecipe,
    helper: HelperKind,
    attr_name: &str,
    upstream_binding: &str,
) -> Result<Vec<(usize, usize, String)>> {
    // Build byte-range edits on the original source so every unrelated comment
    // and section stays intact, then format with embedded `alejandra`.
    let mut edits: Vec<(usize, usize, String)> = Vec::new();

    // 1. Inject `mkGithubUpstream` or `mkUpstream` into function parameter list.
    let fetchurl_used_elsewhere = is_ident_used_outside(
        &recipe.body,
        "fetchurl",
        recipe.fetchurl_apply.node().text_range(),
    );
    edits.push(build_pattern_edit(
        source,
        &recipe.pattern,
        helper.as_str(),
        fetchurl_used_elsewhere,
    )?);

    let update_expr = match helper {
        HelperKind::MkGithubUpstream => "upstream.update".to_string(),
        HelperKind::MkUpstream => {
            format!(
                "upstream.forPackage {{ member = {}; }}",
                nix_string(attr_name)?
            )
        }
    };

    // 2. Rewrite `version` / `let` block and `src` / `update`.
    let version_binding = match helper {
        HelperKind::MkGithubUpstream => "inherit (upstream) version;",
        HelperKind::MkUpstream => "version = upstream.version;",
    };

    if recipe.let_in.is_some() {
        if recipe.version_in_let {
            let range = recipe.version_entry_node.node().text_range();
            edits.push((
                usize::from(range.start()),
                usize::from(range.end()),
                format!("{upstream_binding}\n  {version_binding}"),
            ));
        } else {
            // `let` exists, but `version` was declared inside `mkDerivation`.
            let let_insert = find_let_body_insert_offset(source, &recipe.body)?;
            edits.push((
                let_insert,
                let_insert,
                format!("\n  {upstream_binding}\n  {version_binding}\n"),
            ));
            let ver_range = recipe.version_entry_node.node().text_range();
            edits.push((
                usize::from(ver_range.start()),
                usize::from(ver_range.end()),
                "inherit version;".to_string(),
            ));
        }

        let src_range = recipe.src_entry.node().text_range();
        if recipe.src_is_in_let {
            edits.push((
                usize::from(src_range.start()),
                usize::from(src_range.end()),
                format!(
                    "src = upstream.components.main.sources.source;\n  update = {update_expr};"
                ),
            ));
            if let Some(inherit_src) = find_direct_inherit_entry(&recipe.drv_set, "src") {
                let end = usize::from(inherit_src.node().text_range().end());
                edits.push((end, end, "\n    inherit update;".to_string()));
            } else {
                let insert_at = find_attrset_insert_offset(&recipe.drv_set)?;
                edits.push((insert_at, insert_at, "\n    inherit update;".to_string()));
            }
        } else {
            edits.push((
                usize::from(src_range.start()),
                usize::from(src_range.end()),
                format!(
                    "src = upstream.components.main.sources.source;\n    update = {update_expr};"
                ),
            ));
        }
    } else {
        // No `let` block: wrap the body in `let upstream = ...; in ...`.
        let body_start = usize::from(recipe.body.text_range().start());
        edits.push((
            body_start,
            body_start,
            format!("let\n  {upstream_binding}\n  {version_binding}\nin\n  "),
        ));

        let ver_range = recipe.version_entry_node.node().text_range();
        edits.push((
            usize::from(ver_range.start()),
            usize::from(ver_range.end()),
            "inherit version;".to_string(),
        ));

        let src_range = recipe.src_entry.node().text_range();
        edits.push((
            usize::from(src_range.start()),
            usize::from(src_range.end()),
            format!("src = upstream.components.main.sources.source;\n    update = {update_expr};"),
        ));
    }

    Ok(edits)
}

fn build_pattern_edit(
    source: &str,
    pattern: &Pattern,
    helper: &str,
    keep_fetchurl: bool,
) -> Result<(usize, usize, String)> {
    // Check if the helper is already bound in the pattern.
    for entry in pattern.entries() {
        if entry.name().is_some_and(|ident| ident.as_str() == helper) {
            let start = usize::from(entry.node().text_range().start());
            return Ok((start, start, String::new()));
        }
    }

    // Replace `fetchurl` in-place when nothing else in the recipe uses it.
    if !keep_fetchurl {
        for entry in pattern.entries() {
            if let Some(ident) = entry.name()
                && ident.as_str() == "fetchurl"
            {
                let range = ident.node().text_range();
                return Ok((
                    usize::from(range.start()),
                    usize::from(range.end()),
                    helper.to_string(),
                ));
            }
        }
    }

    // Otherwise insert after `mkDerivation` (or after the opening `{`).
    for entry in pattern.entries() {
        if let Some(ident) = entry.name()
            && ident.as_str() == "mkDerivation"
        {
            let end = usize::from(entry.node().text_range().end());
            return Ok((end, end, format!(", {helper}")));
        }
    }

    let pat_start = usize::from(pattern.node().text_range().start());
    let pat_end = usize::from(pattern.node().text_range().end());
    let slice = source
        .get(pat_start..pat_end)
        .ok_or_else(|| anyhow::anyhow!("pattern range out of bounds"))?;
    let brace_offset = slice
        .find('{')
        .ok_or_else(|| anyhow::anyhow!("function pattern lacks opening brace"))?;
    let insert_at = pat_start + brace_offset + 1;
    let needs_comma = pattern.entries().next().is_some();
    let replacement = if needs_comma {
        format!(" {helper},")
    } else {
        format!(" {helper} ")
    };
    Ok((insert_at, insert_at, replacement))
}
