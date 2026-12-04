//! `rnix` AST traversal, URL template extraction, and text edit application
//! for legacy Nix package recipes.

use anyhow::{Result, bail};
use rnix::StrPart;
use rnix::types::{
    Apply, AttrSet, EntryHolder as _, Ident, KeyValue, LetIn, List, Str, TokenWrapper as _,
    TypedNode as _,
};

use super::{ParsedUrlTemplate, SegmentPart, TemplateSegment};

pub(super) struct ExtractedFetchurl {
    pub(super) templates: Vec<ParsedUrlTemplate>,
    pub(super) hash: String,
}

pub(super) fn extract_fetchurl(
    set: &AttrSet,
    version: &str,
) -> std::result::Result<ExtractedFetchurl, String> {
    let mut urls_node: Option<rnix::SyntaxNode> = None;
    let mut single_url_node: Option<rnix::SyntaxNode> = None;
    let mut hash_node: Option<rnix::SyntaxNode> = None;

    if let Some(inherit) = set.inherits().next() {
        return Err(format!(
            "`fetchurl` uses `inherit` ({}); unsupported by automated migration",
            inherit.node()
        ));
    }

    for entry in set.entries() {
        let Some(key) = entry.key() else {
            return Err("`fetchurl` contains an attribute without a key".to_string());
        };
        let key_parts = key
            .path()
            .map(|node| Ident::cast(node).map(|ident| ident.as_str().to_string()))
            .collect::<Option<Vec<_>>>();
        let Some([field]) = key_parts.as_deref() else {
            return Err("`fetchurl` uses a dynamic or nested attribute key".to_string());
        };
        let Some(value) = entry.value() else {
            return Err(format!("`fetchurl.{field}` has no value"));
        };
        match field.as_str() {
            "urls" => urls_node = Some(value),
            "url" => single_url_node = Some(value),
            "hash" => hash_node = Some(value),
            other => {
                return Err(format!(
                    "`fetchurl` sets unsupported attribute `{other}`; migrate manually"
                ));
            }
        }
    }

    let Some(hash) = hash_node.as_ref().and_then(string_literal) else {
        return Err("`fetchurl` lacks a literal SRI `hash = \"sha256-...\"`".to_string());
    };
    if !hash.starts_with("sha256-") {
        return Err(format!(
            "`fetchurl.hash` must be a `sha256-...` SRI hash (found {hash:?})"
        ));
    }

    let url_nodes = match (urls_node, single_url_node) {
        (Some(list_node), None) => {
            let Some(list) = List::cast(list_node) else {
                return Err("`fetchurl.urls` must be a literal list of URL strings".to_string());
            };
            list.items().collect::<Vec<_>>()
        }
        (None, Some(url_node)) => vec![url_node],
        (Some(_), Some(_)) => {
            return Err("`fetchurl` specifies both `url` and `urls`".to_string());
        }
        (None, None) => {
            return Err("`fetchurl` specifies neither `urls` nor `url`".to_string());
        }
    };

    if url_nodes.is_empty() {
        return Err("`fetchurl.urls` is empty".to_string());
    }

    let mut templates = Vec::with_capacity(url_nodes.len());
    for node in url_nodes {
        let Some(url_str) = Str::cast(node) else {
            return Err("every `fetchurl` URL entry must be a Nix string".to_string());
        };
        templates.push(parse_nix_url_template(&url_str, version)?);
    }

    Ok(ExtractedFetchurl { templates, hash })
}

/// Converts one Nix string expression (possibly containing `${version}`) into a
/// structured [`ParsedUrlTemplate`].
pub(super) fn parse_nix_url_template(
    url_str: &Str,
    version: &str,
) -> std::result::Result<ParsedUrlTemplate, String> {
    #[derive(Clone)]
    enum RawToken {
        Lit(String),
        Version,
    }

    let mut tokens = Vec::new();
    for part in url_str.parts() {
        match part {
            StrPart::Literal(lit) => {
                if !lit.is_empty() {
                    tokens.push(RawToken::Lit(lit));
                }
            }
            StrPart::Ast(expr) => {
                let inner = if expr.kind() == rnix::SyntaxKind::NODE_STRING_INTERPOL {
                    expr.first_child().unwrap_or(expr)
                } else {
                    expr
                };
                let is_version_ident =
                    Ident::cast(inner.clone()).is_some_and(|ident| ident.as_str() == "version");
                if !is_version_ident {
                    return Err(format!(
                        "URL contains unsupported Nix interpolation `${{{}}}`; only `${{version}}` is supported",
                        inner.to_string().trim()
                    ));
                }
                tokens.push(RawToken::Version);
            }
        }
    }

    let Some(RawToken::Lit(first)) = tokens.first_mut() else {
        return Err("URL must begin with a fixed `https://` origin".to_string());
    };
    let Some(after_scheme) = first.strip_prefix("https://") else {
        return Err(
            "non-HTTPS source URL cannot be represented by mkUpstream (requires `https://`)"
                .to_string(),
        );
    };
    let Some((authority, rest_first)) = after_scheme.split_once('/') else {
        return Err("source URL lacks a path after hostname".to_string());
    };
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || authority.contains("..")
    {
        return Err(format!(
            "source URL authority {authority:?} is not a fixed ASCII hostname"
        ));
    }
    let authority = authority.to_string();
    *first = rest_first.to_string();

    // Split path tokens on `/`, rejecting query strings, fragments, or empty segments.
    let mut raw_segments: Vec<Vec<SegmentPart>> = vec![Vec::new()];
    for token in tokens {
        match token {
            RawToken::Version => {
                if let Some(current) = raw_segments.last_mut() {
                    current.push(SegmentPart::ComparisonVersion);
                }
            }
            RawToken::Lit(text) => {
                if text.contains('?') || text.contains('#') {
                    return Err(
                        "source URL contains query parameters or fragments unsupported by mkUpstream"
                            .to_string(),
                    );
                }
                for (index, piece) in text.split('/').enumerate() {
                    if index > 0 {
                        raw_segments.push(Vec::new());
                    }
                    if !piece.is_empty()
                        && let Some(current) = raw_segments.last_mut()
                    {
                        push_literal_with_version_substitution(current, piece, version)?;
                    }
                }
            }
        }
    }

    let mut path = Vec::with_capacity(raw_segments.len());
    for parts in raw_segments {
        if parts.is_empty() {
            return Err("source URL contains an empty path segment".to_string());
        }
        match parts.as_slice() {
            [SegmentPart::Literal(single)] => {
                validate_safe_segment_text(single)?;
                path.push(TemplateSegment::Literal(single.clone()));
            }
            _ => {
                for part in &parts {
                    if let SegmentPart::Literal(lit) = part {
                        validate_safe_segment_text(lit)?;
                    }
                }
                path.push(TemplateSegment::Parts(parts));
            }
        }
    }

    if path.is_empty() {
        return Err("source URL path is empty".to_string());
    }

    Ok(ParsedUrlTemplate { authority, path })
}

fn push_literal_with_version_substitution(
    parts: &mut Vec<SegmentPart>,
    literal: &str,
    version: &str,
) -> std::result::Result<(), String> {
    if version.len() >= 3 && literal.contains(version) {
        let mut remainder = literal;
        while let Some(pos) = remainder.find(version) {
            let prefix = &remainder[..pos];
            if !prefix.is_empty() {
                parts.push(SegmentPart::Literal(prefix.to_string()));
            }
            parts.push(SegmentPart::ComparisonVersion);
            remainder = &remainder[pos + version.len()..];
        }
        if !remainder.is_empty() {
            parts.push(SegmentPart::Literal(remainder.to_string()));
        }
    } else {
        parts.push(SegmentPart::Literal(literal.to_string()));
    }
    Ok(())
}

fn validate_safe_segment_text(text: &str) -> std::result::Result<(), String> {
    if text.is_empty()
        || !text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+')
        })
    {
        return Err(format!(
            "URL path text {text:?} contains characters outside mkUpstream's safe segment alphabet"
        ));
    }
    Ok(())
}


pub(super) fn find_let_body_insert_offset(source: &str, let_node: &rnix::SyntaxNode) -> Result<usize> {
    let start = usize::from(let_node.text_range().start());
    let end = usize::from(let_node.text_range().end());
    let slice = source
        .get(start..end)
        .ok_or_else(|| anyhow::anyhow!("let range out of bounds"))?;
    let let_offset = slice
        .find("let")
        .ok_or_else(|| anyhow::anyhow!("let expression lacks `let` keyword"))?;
    Ok(start + let_offset + "let".len())
}

pub(super) fn find_attrset_insert_offset(set: &AttrSet) -> Result<usize> {
    if let Some(last) = set.entries().last() {
        return Ok(usize::from(last.node().text_range().end()));
    }
    if let Some(last) = set.inherits().last() {
        return Ok(usize::from(last.node().text_range().end()));
    }
    bail!("mkDerivation attribute set has no entries")
}

pub(super) fn find_mk_derivation_calls(node: &rnix::SyntaxNode) -> Vec<AttrSet> {
    node.descendants()
        .filter_map(Apply::cast)
        .filter(|apply| {
            apply
                .lambda()
                .is_some_and(|lambda| lambda.to_string().trim() == "mkDerivation")
        })
        .filter_map(|apply| apply.value().and_then(AttrSet::cast))
        .collect()
}

pub(super) fn find_let_entry(let_in: &LetIn, name: &str) -> Option<KeyValue> {
    let_in
        .entries()
        .find(|entry| single_ident_key(entry).as_deref() == Some(name))
}

pub(super) fn find_direct_entry(set: &AttrSet, name: &str) -> Option<KeyValue> {
    set.entries()
        .find(|entry| single_ident_key(entry).as_deref() == Some(name))
}

pub(super) fn find_direct_inherit_entry(set: &AttrSet, name: &str) -> Option<rnix::types::Inherit> {
    set.inherits().find(|inherit| {
        inherit.from().is_none() && inherit.idents().any(|ident| ident.as_str() == name)
    })
}

pub(super) fn has_direct_inherit(set: &AttrSet, name: &str) -> bool {
    find_direct_inherit_entry(set, name).is_some()
}

pub(super) fn find_meta_homepage(drv_set: &AttrSet) -> Option<String> {
    let meta = find_direct_entry(drv_set, "meta")?.value()?;
    let meta_set = AttrSet::cast(meta)?;
    let homepage = find_direct_entry(&meta_set, "homepage")?.value()?;
    string_literal(&homepage)
}

pub(super) fn single_ident_key(entry: &KeyValue) -> Option<String> {
    let key = entry.key()?;
    let mut parts = key.path();
    let first = Ident::cast(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(first.as_str().to_string())
}

pub(super) fn string_literal(node: &rnix::SyntaxNode) -> Option<String> {
    let string = Str::cast(node.clone())?;
    match string.parts().as_slice() {
        [StrPart::Literal(value)] => Some(value.clone()),
        _ => None,
    }
}

pub(super) fn is_ident_used_outside(root: &rnix::SyntaxNode, name: &str, excluded: rnix::TextRange) -> bool {
    root.descendants().filter_map(Ident::cast).any(|ident| {
        if ident.as_str() != name {
            return false;
        }
        let range = ident.node().text_range();
        range.start() < excluded.start() || range.end() > excluded.end()
    })
}

pub(super) fn apply_edits(source: &str, mut edits: Vec<(usize, usize, String)>) -> Result<String> {
    edits.sort_by_key(|edit| (edit.0, edit.1));
    if edits.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        bail!("internal error: generated source edits overlap");
    }
    let mut output = source.to_string();
    for (start, end, replacement) in edits.into_iter().rev() {
        output.replace_range(start..end, &replacement);
    }
    Ok(output)
}

pub(super) fn nix_string(value: &str) -> Result<String> {
    if value.len() > 4096 || value.bytes().any(|byte| byte == 0) {
        bail!("generated Nix literal is oversized or contains NUL");
    }
    let json = serde_json::to_string(value)?;
    Ok(json.replace("${", "\\${"))
}

