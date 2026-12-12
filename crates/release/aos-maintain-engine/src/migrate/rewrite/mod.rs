//! Nix recipe inspection and rewrite generation for `mkUpstream` /
//! `mkGithubUpstream` contracts.

mod edits;
mod extract;
mod render_upstream;

use std::path::Path;

use anyhow::{Result, bail};

use super::ast::{apply_edits, find_direct_entry, find_meta_homepage, string_literal};
use super::classify::{ClassifiedUpstream, classify_upstream, classify_version};
use super::render::unified_diff;
use super::{HelperKind, InspectionOutcome, MigrateOptions, PlannedMigration, SeriesSpec};

use self::edits::build_migration_edits;
use self::extract::{
    collect_single_fetchurl, detect_existing_upstream_helper, extract_recipe_structure,
};
use self::render_upstream::{UpstreamRenderSpec, render_full_upstream, render_github_upstream};

pub(super) fn inspect_and_migrate(
    owner_path: &str,
    source: &str,
    options: &MigrateOptions,
) -> Result<InspectionOutcome> {
    let parsed = rnix::parse(source);
    if !parsed.errors().is_empty() {
        bail!("recipe is not valid Nix syntax");
    }

    if let Some(early) = detect_existing_upstream_helper(&parsed.node()) {
        return Ok(early);
    }

    let fetchurl_apply = match collect_single_fetchurl(&parsed.node()) {
        Ok(apply) => apply,
        Err(reason) => return Ok(InspectionOutcome::Unsupported(reason)),
    };

    let recipe = match extract_recipe_structure(parsed.node(), fetchurl_apply)? {
        Ok(recipe) => recipe,
        Err(reason) => return Ok(InspectionOutcome::Unsupported(reason)),
    };

    let attr_name = Path::new(owner_path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| anyhow::anyhow!("cannot derive package attribute name from {owner_path}"))?
        .to_string();
    let pname = find_direct_entry(&recipe.drv_set, "pname")
        .and_then(|entry| entry.value())
        .and_then(|node| string_literal(&node))
        .unwrap_or_else(|| attr_name.clone());
    let homepage = find_meta_homepage(&recipe.drv_set);

    let ClassifiedUpstream {
        helper,
        discovery,
        repology_hint,
        default_risk: inferred_risk,
        mut warnings,
    } = classify_upstream(
        &attr_name,
        &pname,
        &recipe.version,
        &recipe.extracted_fetch.templates,
        homepage.as_deref(),
        options,
    )?;

    let (version_scheme, inferred_major) = classify_version(&recipe.version);
    if version_scheme == "provider" {
        warnings.push(format!(
            "version {:?} is neither semver nor dotted numeric; review releasePolicy.versionScheme",
            recipe.version
        ));
    }

    let series = match options.series {
        Some(explicit) => Some(explicit),
        None => inferred_major.map(|major| SeriesSpec { major, minor: None }),
    };
    let stream = series
        .map(SeriesSpec::stream_label)
        .unwrap_or_else(|| "main".to_string());
    let unit_id = format!("{attr_name}-{stream}");
    let risk_floor = options.risk.unwrap_or(inferred_risk);
    let repology = options
        .repology
        .clone()
        .or_else(|| repology_hint.map(str::to_string));

    let render_spec = UpstreamRenderSpec {
        unit_id: &unit_id,
        family: &attr_name,
        stream: &stream,
        owner: owner_path,
        version: &recipe.version,
        discovery: &discovery,
        repology: repology.as_deref(),
        series,
        version_scheme,
        risk_floor,
        explicit_risk: options.risk.is_some(),
        templates: &recipe.extracted_fetch.templates,
        hash: &recipe.extracted_fetch.hash,
    };
    let upstream_binding = match helper {
        HelperKind::MkGithubUpstream => render_github_upstream(&render_spec)?,
        HelperKind::MkUpstream => render_full_upstream(&render_spec)?,
    };

    let edits = build_migration_edits(source, &recipe, helper, &attr_name, &upstream_binding)?;
    let rewritten = apply_edits(source, edits)?;
    let formatted = format_and_verify_nix(owner_path, rewritten)?;
    let patch = unified_diff(owner_path, source, &formatted);

    Ok(InspectionOutcome::Migrated(PlannedMigration {
        helper,
        provider: discovery.provider_name().to_string(),
        unit_id,
        version: recipe.version,
        repository: discovery.repository().map(str::to_string),
        formatted_source: formatted,
        patch,
        warnings,
    }))
}

fn format_and_verify_nix(owner_path: &str, rewritten: String) -> Result<String> {
    let (fmt_status, formatted) = alejandra::format::in_memory(owner_path.to_string(), rewritten);
    if let alejandra::format::Status::Error(error) = fmt_status {
        bail!("alejandra failed to format migrated recipe: {error}");
    }

    let reparsed = rnix::parse(&formatted);
    if !reparsed.errors().is_empty() {
        bail!("migrated recipe failed Nix syntax round-trip verification");
    }

    Ok(formatted)
}
