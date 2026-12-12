//! Comment-preserving, compare-and-swap mutations for `mkUpstream` literals.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use aos_package_maintenance::plan::SemanticMutation;
use rnix::StrPart;
use rnix::types::{
    Apply, AttrSet, EntryHolder as _, Ident, KeyValue, Str, TokenWrapper as _, TypedNode as _,
};

const REPAIR_SCOPE_SENTINEL: &str = "__AOS_REPAIR_SCOPE_VALUE__";

#[derive(Clone, Copy)]
enum ContractKind {
    Full,
    Github,
}

/// Applies exact semantic mutations to one uniquely identified `mkUpstream` set.
///
/// The returned source preserves every byte outside literal value ranges. No
/// source positions, regular expressions, or first-match fallback are used.
///
/// # Errors
///
/// Returns an error for invalid Nix syntax, dynamic attribute paths, missing
/// or duplicate units/fields, non-literal values, or expected-value mismatch.
pub(super) fn apply(source: &str, unit_id: &str, mutations: &[SemanticMutation]) -> Result<String> {
    let parsed = rnix::parse(source);
    if !parsed.errors().is_empty() {
        bail!("owner file is not valid Nix syntax");
    }
    let candidates = parsed
        .node()
        .descendants()
        .filter_map(Apply::cast)
        .filter_map(|apply| {
            let kind = match apply.lambda()?.to_string().trim() {
                "mkUpstream" => ContractKind::Full,
                "mkGithubUpstream" => ContractKind::Github,
                _ => return None,
            };
            apply.value().and_then(AttrSet::cast).map(|set| (kind, set))
        })
        .filter(|(_, set)| {
            collect_fields(set)
                .ok()
                .and_then(|fields| fields.get(&vec!["unitId".to_string()]).cloned())
                .and_then(|values| values.first().cloned())
                .and_then(|value| string_literal(&value))
                .is_some_and(|value| value == unit_id)
        })
        .collect::<Vec<_>>();
    if candidates.len() != 1 {
        bail!("owner file must contain exactly one matching literal mkUpstream unit");
    }
    let (kind, set) = candidates
        .first()
        .ok_or_else(|| anyhow::anyhow!("matching mkUpstream unit disappeared"))?;
    let fields = collect_fields(set)?;
    let mut replacements: Vec<(usize, usize, String)> = Vec::with_capacity(mutations.len());
    for mutation in mutations {
        let field_path = editable_path(*kind, &mutation.field_path)?;
        let values = fields
            .get(&field_path)
            .ok_or_else(|| anyhow::anyhow!("planned semantic field is absent"))?;
        if values.len() != 1 {
            bail!("planned semantic field is not unique");
        }
        let value = values
            .first()
            .ok_or_else(|| anyhow::anyhow!("planned semantic field disappeared"))?;
        let current = string_literal(value)
            .ok_or_else(|| anyhow::anyhow!("planned semantic field is not a literal string"))?;
        if current != mutation.expected {
            bail!("planned semantic field does not match its expected old value");
        }
        let range = value.text_range();
        let replacement = (
            usize::from(range.start()),
            usize::from(range.end()),
            nix_string(&mutation.replacement)?,
        );
        if let Some(existing) = replacements
            .iter()
            .find(|existing| existing.0 == replacement.0 && existing.1 == replacement.1)
        {
            if existing.2 != replacement.2 {
                bail!("planned semantic mutations disagree on one concise contract field");
            }
        } else {
            replacements.push(replacement);
        }
    }
    replacements.sort_by_key(|replacement| replacement.0);
    if replacements.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        bail!("planned semantic mutation ranges overlap");
    }

    let mut output = source.to_string();
    for (start, end, replacement) in replacements.into_iter().rev() {
        output.replace_range(start..end, &replacement);
    }
    let reparsed = rnix::parse(&output);
    if !reparsed.errors().is_empty() {
        bail!("semantic mutation produced invalid Nix syntax");
    }
    Ok(output)
}

/// Verifies that a repair changes only explicitly authorized builder values.
///
/// # Errors
///
/// Returns an error when either document is invalid, the package builder or
/// scoped fields are ambiguous, or any byte outside a scoped value changes.
pub(super) fn validate_repair_scope(
    before: &str,
    after: &str,
    allowed_fields: &[String],
) -> Result<()> {
    if allowed_fields.is_empty() {
        bail!("the immutable update plan grants no semantic repair scope");
    }
    let before_masked = mask_repair_scope(before, allowed_fields)?;
    let after_masked = mask_repair_scope(after, allowed_fields)?;
    if before_masked != after_masked {
        bail!("repair changes bytes outside the plan's explicit semantic scope");
    }
    Ok(())
}

fn mask_repair_scope(source: &str, allowed_fields: &[String]) -> Result<String> {
    let parsed = rnix::parse(source);
    if !parsed.errors().is_empty() {
        bail!("repair owner is not valid Nix syntax");
    }
    let candidates = parsed
        .node()
        .descendants()
        .filter_map(Apply::cast)
        .filter(|apply| {
            !matches!(
                apply.lambda().as_ref().map(ToString::to_string).as_deref(),
                Some("mkUpstream" | "mkGithubUpstream" | "mkManualUpstream")
            )
        })
        .filter_map(|apply| apply.value().and_then(AttrSet::cast))
        .filter_map(|set| {
            let entries = set
                .entries()
                .filter_map(|entry| {
                    let path = key_path(&entry).ok()?;
                    let [field] = path.as_slice() else {
                        return None;
                    };
                    Some((field.clone(), entry.value()?))
                })
                .collect::<BTreeMap<_, _>>();
            allowed_fields
                .iter()
                .all(|field| entries.contains_key(field))
                .then_some(entries)
        })
        .collect::<Vec<_>>();
    let [entries] = candidates.as_slice() else {
        bail!("repair scope does not identify exactly one package builder");
    };
    let mut ranges = allowed_fields
        .iter()
        .map(|field| {
            let value = entries
                .get(field)
                .ok_or_else(|| anyhow::anyhow!("repair-scope field disappeared"))?;
            let range = value.text_range();
            Ok((usize::from(range.start()), usize::from(range.end())))
        })
        .collect::<Result<Vec<_>>>()?;
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        bail!("repair-scope fields overlap");
    }
    let mut masked = source.to_string();
    for (start, end) in ranges.into_iter().rev() {
        masked.replace_range(start..end, REPAIR_SCOPE_SENTINEL);
    }
    Ok(masked)
}

fn editable_path(kind: ContractKind, normalized: &[String]) -> Result<Vec<String>> {
    if matches!(kind, ContractKind::Full) {
        return Ok(normalized.to_vec());
    }
    let concise = match normalized {
        [package, current] if package == "package" && current == "currentVersion" => {
            vec!["version".to_string()]
        }
        [components, _, current, field]
            if components == "components"
                && current == "current"
                && field == "comparisonVersion" =>
        {
            vec!["version".to_string()]
        }
        [components, _, current, field]
            if components == "components" && current == "current" && field == "upstreamId" =>
        {
            vec!["upstreamId".to_string()]
        }
        [components, _, sources, _, hash]
            if components == "components" && sources == "sources" && hash == "hash" =>
        {
            vec!["source".to_string(), "hash".to_string()]
        }
        [artifacts, slot, hash] if artifacts == "artifacts" && hash == "hash" => {
            vec![artifacts.clone(), slot.clone(), hash.clone()]
        }
        _ => bail!("concise GitHub contract does not expose the planned semantic field"),
    };
    Ok(concise)
}

fn collect_fields(set: &AttrSet) -> Result<BTreeMap<Vec<String>, Vec<rnix::SyntaxNode>>> {
    let mut output = BTreeMap::new();
    collect_set(set, &[], &mut output)?;
    Ok(output)
}

fn collect_set(
    set: &AttrSet,
    prefix: &[String],
    output: &mut BTreeMap<Vec<String>, Vec<rnix::SyntaxNode>>,
) -> Result<()> {
    for entry in set.entries() {
        let mut path = prefix.to_vec();
        path.extend(key_path(&entry)?);
        let value = entry
            .value()
            .ok_or_else(|| anyhow::anyhow!("Nix attribute lacks a value"))?;
        output.entry(path.clone()).or_default().push(value.clone());
        if let Some(child) = AttrSet::cast(value) {
            collect_set(&child, &path, output)?;
        }
    }
    Ok(())
}

fn key_path(entry: &KeyValue) -> Result<Vec<String>> {
    let key = entry
        .key()
        .ok_or_else(|| anyhow::anyhow!("Nix attribute lacks a key"))?;
    key.path()
        .map(|node| {
            Ident::cast(node)
                .map(|ident| ident.as_str().to_string())
                .ok_or_else(|| anyhow::anyhow!("dynamic Nix attribute path is not editable"))
        })
        .collect()
}

pub(crate) fn string_literal(node: &rnix::SyntaxNode) -> Option<String> {
    let string = Str::cast(node.clone())?;
    match string.parts().as_slice() {
        [StrPart::Literal(value)] => Some(value.to_string()),
        _ => None,
    }
}

/// Formats `value` as a bounded, escaped Nix string literal.
///
/// # Errors
///
/// Returns an error if `value` exceeds 4096 bytes or contains a NUL byte.
pub(crate) fn nix_string(value: &str) -> Result<String> {
    if value.len() > 4096 {
        bail!("Nix string literal is oversized");
    }
    aos_core::text::escape_nix_string(value)
        .map_err(|_| anyhow::anyhow!("Nix string literal contains NUL"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mutation(path: &[&str], expected: &str, replacement: &str) -> SemanticMutation {
        SemanticMutation {
            owner: "pkgs/test.nix".to_string(),
            field_path: path.iter().map(|part| (*part).to_string()).collect(),
            expected: expected.to_string(),
            replacement: replacement.to_string(),
        }
    }

    #[test]
    fn edits_only_exact_literals_in_the_selected_unit() -> Result<()> {
        let source = r#"let
  upstream = mkUpstream {
    unitId = "zlib-1";
    package.currentVersion = "1.3.1"; # keep this comment
    components.main.current = {
      upstreamId = "v1.3.1";
      comparisonVersion = "1.3.1";
    };
  };
  unrelated = "1.3.1";
in upstream
"#;
        let updated = apply(
            source,
            "zlib-1",
            &[
                mutation(&["package", "currentVersion"], "1.3.1", "1.3.2"),
                mutation(
                    &["components", "main", "current", "upstreamId"],
                    "v1.3.1",
                    "v1.3.2",
                ),
            ],
        )?;

        assert!(updated.contains("currentVersion = \"1.3.2\"; # keep this comment"));
        assert!(updated.contains("upstreamId = \"v1.3.2\";"));
        assert!(updated.contains("unrelated = \"1.3.1\";"));
        Ok(())
    }

    #[test]
    fn expected_value_mismatch_and_duplicate_units_fail_closed() {
        let source = r#"mkUpstream { unitId = "zlib-1"; package.currentVersion = "1"; }"#;
        assert!(
            apply(
                source,
                "zlib-1",
                &[mutation(&["package", "currentVersion"], "0", "2")]
            )
            .is_err()
        );
        let duplicate = format!("[ ({source}) ({source}) ]");
        assert!(apply(&duplicate, "zlib-1", &[]).is_err());
    }

    #[test]
    fn concise_github_contract_maps_normalized_fields_once() -> Result<()> {
        let source = r#"let upstream = mkGithubUpstream {
  unitId = "demo-1";
  version = "1.0.0";
  upstreamId = "v1.0.0";
  source.hash = "sha256-old";
  artifacts.cargoDeps.hash = "sha256-old-deps";
}; in upstream"#;
        let updated = apply(
            source,
            "demo-1",
            &[
                mutation(&["package", "currentVersion"], "1.0.0", "1.1.0"),
                mutation(
                    &["components", "main", "current", "comparisonVersion"],
                    "1.0.0",
                    "1.1.0",
                ),
                mutation(
                    &["components", "main", "current", "upstreamId"],
                    "v1.0.0",
                    "v1.1.0",
                ),
                mutation(
                    &["components", "main", "sources", "source", "hash"],
                    "sha256-old",
                    "sha256-new",
                ),
                mutation(
                    &["artifacts", "cargoDeps", "hash"],
                    "sha256-old-deps",
                    "sha256-new-deps",
                ),
            ],
        )?;
        assert!(updated.contains("version = \"1.1.0\";"));
        assert!(updated.contains("upstreamId = \"v1.1.0\";"));
        assert!(updated.contains("source.hash = \"sha256-new\";"));
        assert!(updated.contains("artifacts.cargoDeps.hash = \"sha256-new-deps\";"));
        Ok(())
    }

    #[test]
    fn repair_scope_masks_only_one_explicit_builder_value() -> Result<()> {
        let before = r#"mkCargoPackage {
  pname = "demo";
  postPatch = "old";
  doCheck = true;
}"#;
        let allowed = vec!["postPatch".to_string()];
        let scoped = before.replace("postPatch = \"old\"", "postPatch = \"new\"");
        validate_repair_scope(before, &scoped, &allowed)?;

        let weakened = scoped.replace("doCheck = true", "doCheck = false");
        assert!(validate_repair_scope(before, &weakened, &allowed).is_err());
        assert!(validate_repair_scope(before, &scoped, &[]).is_err());
        Ok(())
    }
}
