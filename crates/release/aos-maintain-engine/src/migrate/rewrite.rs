//! Nix recipe inspection and rewrite generation for `mkUpstream` /
//! `mkGithubUpstream` contracts.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, bail};
use rnix::types::{
    Apply, AttrSet, Lambda, LetIn, Pattern, Root, TokenWrapper as _, TypedNode as _, Wrapper as _,
};

use crate::options::MaintainMigrateRisk;

use super::ast::{
    apply_edits, extract_fetchurl, find_attrset_insert_offset, find_direct_entry,
    find_direct_inherit_entry, find_let_body_insert_offset, find_let_entry,
    find_mk_derivation_calls, find_meta_homepage, has_direct_inherit, is_ident_used_outside,
    nix_string, string_literal,
};
use super::classify::{ClassifiedUpstream, classify_upstream, classify_version};
use super::render::unified_diff;
use super::{
    DiscoverySpec, GITHUB_REDIRECT_HOSTS, HelperKind, InspectionOutcome, MigrateOptions,
    ParsedUrlTemplate, PlannedMigration, SegmentPart, SeriesSpec, TemplateSegment,
    UNSUPPORTED_FETCHERS, risk_name,
};

pub(super) fn inspect_and_migrate(
    owner_path: &str,
    source: &str,
    options: &MigrateOptions,
) -> Result<InspectionOutcome> {
    let parsed = rnix::parse(source);
    if !parsed.errors().is_empty() {
        bail!("recipe is not valid Nix syntax");
    }

    // Detect already-migrated or manual recipes before attempting rewrites.
    for apply in parsed.node().descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        match lambda.to_string().trim() {
            "mkUpstream" => {
                return Ok(InspectionOutcome::AlreadyMigrated {
                    helper: HelperKind::MkUpstream,
                });
            }
            "mkGithubUpstream" => {
                return Ok(InspectionOutcome::AlreadyMigrated {
                    helper: HelperKind::MkGithubUpstream,
                });
            }
            "mkManualUpstream" => {
                return Ok(InspectionOutcome::Unsupported(
                    "recipe already declares mkManualUpstream; migrate manually to opt into automated discovery"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }

    // Refuse recipes with fetchgit or derived fixed-output artifact fetchers so
    // we never silently drop declared fixed-output associations.
    let mut fetchurl_calls = Vec::new();
    for apply in parsed.node().descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        let callee = lambda.to_string();
        let callee = callee.trim();
        if callee == "fetchgit" || callee.ends_with(".fetchgit") {
            return Ok(InspectionOutcome::Unsupported(
                "recipe uses fetchgit; mkUpstream currently only supports fetchurl sources"
                    .to_string(),
            ));
        }
        if UNSUPPORTED_FETCHERS
            .iter()
            .any(|name| callee == *name || callee.ends_with(&format!(".{name}")))
        {
            return Ok(InspectionOutcome::Unsupported(format!(
                "recipe uses derived fixed-output materializer `{callee}`; declare artifact slots manually"
            )));
        }
        if callee == "fetchurl" {
            fetchurl_calls.push(apply);
        }
    }

    if fetchurl_calls.is_empty() {
        return Ok(InspectionOutcome::Unsupported(
            "recipe contains no `fetchurl` call to migrate".to_string(),
        ));
    }
    if fetchurl_calls.len() > 1 {
        return Ok(InspectionOutcome::Unsupported(format!(
            "recipe contains {} `fetchurl` calls; multi-source recipes require manual migration",
            fetchurl_calls.len()
        )));
    }

    let root = Root::cast(parsed.node())
        .ok_or_else(|| anyhow::anyhow!("parsed Nix document lacked a root node"))?;
    let Some(root_expr) = root.inner() else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe is empty".to_string(),
        ));
    };
    let Some(lambda) = Lambda::cast(root_expr) else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe root must be a `{ ... }:` function".to_string(),
        ));
    };
    let Some(pattern) = lambda.arg().and_then(Pattern::cast) else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe function must accept an attribute-set pattern `{ ... }:`".to_string(),
        ));
    };
    let Some(body) = lambda.body() else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe function has no body".to_string(),
        ));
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
        return Ok(InspectionOutcome::Unsupported(format!(
            "expected exactly one `mkDerivation {{ ... }}` call in recipe body, found {}",
            mk_derivations.len()
        )));
    }
    let drv_set = mk_derivations
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("mkDerivation call disappeared"))?;

    if find_direct_entry(&drv_set, "update").is_some() || has_direct_inherit(&drv_set, "update") {
        return Ok(InspectionOutcome::Unsupported(
            "mkDerivation already declares an `update` attribute".to_string(),
        ));
    }

    // Locate the literal `version` binding (prefer `let`, fall back to `mkDerivation`).
    let let_version_entry = let_in
        .as_ref()
        .and_then(|let_expr| find_let_entry(let_expr, "version"));
    let drv_version_entry = find_direct_entry(&drv_set, "version");

    let (version, version_in_let, version_entry_node) =
        match (&let_version_entry, &drv_version_entry) {
            (Some(entry), _) => {
                let Some(val) = entry.value().and_then(|node| string_literal(&node)) else {
                    return Ok(InspectionOutcome::Unsupported(
                        "`version` in `let` block is not a plain string literal".to_string(),
                    ));
                };
                (val, true, entry.clone())
            }
            (None, Some(entry)) => {
                let Some(val) = entry.value().and_then(|node| string_literal(&node)) else {
                    return Ok(InspectionOutcome::Unsupported(
                        "`version` in `mkDerivation` is not a plain string literal".to_string(),
                    ));
                };
                (val, false, entry.clone())
            }
            (None, None) => {
                return Ok(InspectionOutcome::Unsupported(
                    "recipe does not declare a literal `version = \"...\"` binding".to_string(),
                ));
            }
        };

    if version.is_empty() {
        return Ok(InspectionOutcome::Unsupported(
            "recipe declares an empty `version` literal".to_string(),
        ));
    }

    // Locate the single `src = fetchurl { ... };` binding.
    let src_in_drv = find_direct_entry(&drv_set, "src");
    let src_in_let = let_in
        .as_ref()
        .and_then(|let_expr| find_let_entry(let_expr, "src"));
    let fetchurl_apply = fetchurl_calls
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("fetchurl call disappeared"))?;
    let Some(fetchurl_set) = fetchurl_apply.value().and_then(AttrSet::cast) else {
        return Ok(InspectionOutcome::Unsupported(
            "`fetchurl` argument must be a literal attribute set".to_string(),
        ));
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
        return Ok(InspectionOutcome::Unsupported(
            "`fetchurl` call is not directly bound to `src = fetchurl { ... };`".to_string(),
        ));
    };

    // Extract and validate `urls` / `url` and `hash`.
    let extracted_fetch = match extract_fetchurl(&fetchurl_set, &version) {
        Ok(extracted) => extracted,
        Err(reason) => return Ok(InspectionOutcome::Unsupported(reason)),
    };

    let attr_name = Path::new(owner_path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| anyhow::anyhow!("cannot derive package attribute name from {owner_path}"))?
        .to_string();
    let pname = find_direct_entry(&drv_set, "pname")
        .and_then(|entry| entry.value())
        .and_then(|node| string_literal(&node))
        .unwrap_or_else(|| attr_name.clone());
    let homepage = find_meta_homepage(&drv_set);

    let ClassifiedUpstream {
        helper,
        discovery,
        repology_hint,
        default_risk: inferred_risk,
        mut warnings,
    } = classify_upstream(
        &attr_name,
        &pname,
        &version,
        &extracted_fetch.templates,
        homepage.as_deref(),
        options,
    )?;

    let (version_scheme, inferred_major) = classify_version(&version);
    if version_scheme == "provider" {
        warnings.push(format!(
            "version {version:?} is neither semver nor dotted numeric; review releasePolicy.versionScheme"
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
        version: &version,
        discovery: &discovery,
        repology: repology.as_deref(),
        series,
        version_scheme,
        risk_floor,
        explicit_risk: options.risk.is_some(),
        templates: &extracted_fetch.templates,
        hash: &extracted_fetch.hash,
    };
    let upstream_binding = match helper {
        HelperKind::MkGithubUpstream => render_github_upstream(&render_spec)?,
        HelperKind::MkUpstream => render_full_upstream(&render_spec)?,
    };

    // Build byte-range edits on the original source so every unrelated comment
    // and section stays intact, then format with embedded `alejandra`.
    let mut edits: Vec<(usize, usize, String)> = Vec::new();

    // 1. Inject `mkGithubUpstream` or `mkUpstream` into function parameter list.
    let fetchurl_used_elsewhere =
        is_ident_used_outside(&body, "fetchurl", fetchurl_apply.node().text_range());
    edits.push(build_pattern_edit(
        source,
        &pattern,
        helper.as_str(),
        fetchurl_used_elsewhere,
    )?);

    let update_expr = match helper {
        HelperKind::MkGithubUpstream => "upstream.update".to_string(),
        HelperKind::MkUpstream => {
            format!(
                "upstream.forPackage {{ member = {}; }}",
                nix_string(&attr_name)?
            )
        }
    };

    // 2. Rewrite `version` / `let` block and `src` / `update`.
    let version_binding = match helper {
        HelperKind::MkGithubUpstream => "inherit (upstream) version;",
        HelperKind::MkUpstream => "version = upstream.version;",
    };

    if let Some(_let_expr) = &let_in {
        if version_in_let {
            let range = version_entry_node.node().text_range();
            edits.push((
                usize::from(range.start()),
                usize::from(range.end()),
                format!("{upstream_binding}\n  {version_binding}"),
            ));
        } else {
            // `let` exists, but `version` was declared inside `mkDerivation`.
            let let_insert = find_let_body_insert_offset(source, &body)?;
            edits.push((
                let_insert,
                let_insert,
                format!("\n  {upstream_binding}\n  {version_binding}\n"),
            ));
            let ver_range = version_entry_node.node().text_range();
            edits.push((
                usize::from(ver_range.start()),
                usize::from(ver_range.end()),
                "inherit version;".to_string(),
            ));
        }

        let src_range = src_entry.node().text_range();
        if src_is_in_let {
            edits.push((
                usize::from(src_range.start()),
                usize::from(src_range.end()),
                format!(
                    "src = upstream.components.main.sources.source;\n  update = {update_expr};"
                ),
            ));
            if let Some(inherit_src) = find_direct_inherit_entry(&drv_set, "src") {
                let end = usize::from(inherit_src.node().text_range().end());
                edits.push((end, end, "\n    inherit update;".to_string()));
            } else {
                let insert_at = find_attrset_insert_offset(&drv_set)?;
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
        let body_start = usize::from(body.text_range().start());
        edits.push((
            body_start,
            body_start,
            format!("let\n  {upstream_binding}\n  {version_binding}\nin\n  "),
        ));

        let ver_range = version_entry_node.node().text_range();
        edits.push((
            usize::from(ver_range.start()),
            usize::from(ver_range.end()),
            "inherit version;".to_string(),
        ));

        let src_range = src_entry.node().text_range();
        edits.push((
            usize::from(src_range.start()),
            usize::from(src_range.end()),
            format!("src = upstream.components.main.sources.source;\n    update = {update_expr};"),
        ));
    }

    let rewritten = apply_edits(source, edits)?;
    let (fmt_status, formatted) = alejandra::format::in_memory(owner_path.to_string(), rewritten);
    if let alejandra::format::Status::Error(error) = fmt_status {
        bail!("alejandra failed to format migrated recipe: {error}");
    }

    let reparsed = rnix::parse(&formatted);
    if !reparsed.errors().is_empty() {
        bail!("migrated recipe failed Nix syntax round-trip verification");
    }

    let patch = unified_diff(owner_path, source, &formatted);

    Ok(InspectionOutcome::Migrated(PlannedMigration {
        helper,
        provider: discovery.provider_name().to_string(),
        unit_id,
        version,
        repository: discovery.repository().map(str::to_string),
        formatted_source: formatted,
        patch,
        warnings,
    }))
}


struct UpstreamRenderSpec<'a> {
    unit_id: &'a str,
    family: &'a str,
    stream: &'a str,
    owner: &'a str,
    version: &'a str,
    discovery: &'a DiscoverySpec,
    repology: Option<&'a str>,
    series: Option<SeriesSpec>,
    version_scheme: &'a str,
    risk_floor: MaintainMigrateRisk,
    explicit_risk: bool,
    templates: &'a [ParsedUrlTemplate],
    hash: &'a str,
}

fn render_github_upstream(spec: &UpstreamRenderSpec<'_>) -> Result<String> {
    let UpstreamRenderSpec {
        unit_id,
        family,
        stream,
        owner,
        version,
        discovery,
        repology,
        series,
        version_scheme,
        risk_floor,
        explicit_risk,
        templates,
        hash,
    } = *spec;
    let (repository, provider, tag_prefix) = match discovery {
        DiscoverySpec::GithubReleases {
            repository,
            tag_prefix,
        } => (repository.as_str(), "github-releases", tag_prefix.as_str()),
        DiscoverySpec::GithubTags {
            repository,
            tag_prefix,
        } => (repository.as_str(), "github-tags", tag_prefix.as_str()),
        DiscoverySpec::GoReleases => {
            bail!("go-releases provider requires mkUpstream, not mkGithubUpstream")
        }
    };
    let upstream_id = discovery.upstream_id(version);

    let mut lines = Vec::new();
    lines.push("upstream = mkGithubUpstream {".to_string());
    lines.push(format!("  unitId = {};", nix_string(unit_id)?));
    lines.push(format!("  family = {};", nix_string(family)?));
    lines.push(format!("  stream = {};", nix_string(stream)?));
    lines.push(format!("  owner = {};", nix_string(owner)?));
    lines.push(format!("  version = {};", nix_string(version)?));
    lines.push(format!("  upstreamId = {};", nix_string(&upstream_id)?));
    lines.push(format!("  repository = {};", nix_string(repository)?));
    lines.push(format!("  provider = {};", nix_string(provider)?));
    if !tag_prefix.is_empty() {
        lines.push(format!("  tagPrefix = {};", nix_string(tag_prefix)?));
    }
    if let Some(project) = repology {
        lines.push(format!("  repology = {};", nix_string(project)?));
    }
    if let Some(series) = series {
        lines.push(format!("  major = {};", series.major));
        if let Some(minor) = series.minor {
            lines.push(format!("  minor = {minor};"));
        }
    }
    if version_scheme != "semver" {
        lines.push(format!(
            "  versionScheme = {};",
            nix_string(version_scheme)?
        ));
    }
    if explicit_risk || risk_floor != MaintainMigrateRisk::Normal {
        lines.push(format!(
            "  riskFloor = {};",
            nix_string(risk_name(risk_floor))?
        ));
    }

    if templates.len() == 1
        && let Some(first) = templates.first()
    {
        lines.push("  source = {".to_string());
        lines.push(format!(
            "    authority = {};",
            nix_string(&first.authority)?
        ));
        lines.push(format!("    path = {};", render_path_list(&first.path)?));
        lines.push(format!("    hash = {};", nix_string(hash)?));
        lines.push("  };".to_string());
    } else {
        let redirect_hosts = compute_redirect_hosts(templates);
        lines.push("  source = {".to_string());
        lines.push(format!(
            "    urlTemplates = {};",
            render_url_templates(templates)?
        ));
        lines.push(format!("    hash = {};", nix_string(hash)?));
        lines.push(format!(
            "    allowedRedirectHosts = {};",
            render_string_list(&redirect_hosts)?
        ));
        lines.push("  };".to_string());
    }
    lines.push("};".to_string());

    Ok(lines.join("\n"))
}

fn render_full_upstream(spec: &UpstreamRenderSpec<'_>) -> Result<String> {
    let UpstreamRenderSpec {
        unit_id,
        family,
        stream,
        owner,
        version,
        discovery,
        repology,
        series,
        version_scheme,
        risk_floor,
        explicit_risk: _,
        templates,
        hash,
    } = *spec;
    let upstream_id = discovery.upstream_id(version);
    let redirect_hosts = compute_redirect_hosts(templates);
    let repology_project = repology.unwrap_or(family);

    let mut lines = Vec::new();
    lines.push("upstream = mkUpstream {".to_string());
    lines.push("  schema = \"aos.package-update/v1\";".to_string());
    lines.push(format!("  unitId = {};", nix_string(unit_id)?));
    lines.push(format!("  family = {};", nix_string(family)?));
    lines.push(format!("  stream = {};", nix_string(stream)?));
    lines.push(format!("  owner = {};", nix_string(owner)?));
    lines.push("  classification = \"automatic\";".to_string());
    lines.push("  package = {".to_string());
    lines.push(format!("    currentVersion = {};", nix_string(version)?));
    lines.push("    versionProjection = {".to_string());
    lines.push("      kind = \"component-field\";".to_string());
    lines.push("      component = \"main\";".to_string());
    lines.push("      field = \"comparisonVersion\";".to_string());
    lines.push("    };".to_string());
    lines.push("  };".to_string());
    lines.push("  components.main = {".to_string());
    lines.push("    current = {".to_string());
    lines.push(format!("      upstreamId = {};", nix_string(&upstream_id)?));
    lines.push(format!(
        "      comparisonVersion = {};",
        nix_string(version)?
    ));
    lines.push("    };".to_string());
    lines.push("    discovery = {".to_string());
    lines.push("      primary = {".to_string());
    match discovery {
        DiscoverySpec::GoReleases => {
            lines.push("        provider = \"go-releases\";".to_string());
        }
        DiscoverySpec::GithubReleases {
            repository,
            tag_prefix,
        } => {
            lines.push("        provider = \"github-releases\";".to_string());
            lines.push(format!("        repository = {};", nix_string(repository)?));
            if !tag_prefix.is_empty() {
                lines.push(format!("        tagPrefix = {};", nix_string(tag_prefix)?));
            }
        }
        DiscoverySpec::GithubTags {
            repository,
            tag_prefix,
        } => {
            lines.push("        provider = \"github-tags\";".to_string());
            lines.push(format!("        repository = {};", nix_string(repository)?));
            if !tag_prefix.is_empty() {
                lines.push(format!("        tagPrefix = {};", nix_string(tag_prefix)?));
            }
        }
    }
    lines.push("      };".to_string());
    lines.push(format!(
        "      advisors.repology.project = {};",
        nix_string(repology_project)?
    ));
    lines.push("    };".to_string());
    lines.push("    releasePolicy = {".to_string());
    lines.push("      strategy = \"latest-in-series\";".to_string());
    lines.push(format!(
        "      versionScheme = {};",
        nix_string(version_scheme)?
    ));
    if let Some(series) = series {
        match series.minor {
            Some(minor) => {
                lines.push("      series = {".to_string());
                lines.push(format!("        major = {};", series.major));
                lines.push(format!("        minor = {minor};"));
                lines.push("      };".to_string());
            }
            None => {
                lines.push(format!("      series.major = {};", series.major));
            }
        }
    }
    lines.push("      allowPrerelease = false;".to_string());
    lines.push("      minimumAgeDays = 3;".to_string());
    lines.push("    };".to_string());
    lines.push("    sources.source = {".to_string());
    lines.push("      fetcher = \"fetchurl\";".to_string());
    lines.push(format!(
        "      urlTemplates = {};",
        render_url_templates(templates)?
    ));
    lines.push(format!("      hash = {};", nix_string(hash)?));
    lines.push("      hashMode = \"flat\";".to_string());
    lines.push(format!(
        "      allowedRedirectHosts = {};",
        render_string_list(&redirect_hosts)?
    ));
    lines.push("    };".to_string());
    lines.push("  };".to_string());
    lines.push("  policy = {".to_string());
    lines.push("    lifecycle = \"supported\";".to_string());
    lines.push(format!(
        "    riskFloor = {};",
        nix_string(risk_name(risk_floor))?
    ));
    lines.push("  };".to_string());
    lines.push("};".to_string());

    Ok(lines.join("\n"))
}

fn render_url_templates(templates: &[ParsedUrlTemplate]) -> Result<String> {
    let mut rendered = Vec::with_capacity(templates.len());
    for template in templates {
        rendered.push(format!(
            "{{\n  scheme = \"https\";\n  authority = {};\n  path = {};\n}}",
            nix_string(&template.authority)?,
            render_path_list(&template.path)?
        ));
    }
    Ok(format!("[\n{}\n]", rendered.join("\n")))
}

fn render_path_list(segments: &[TemplateSegment]) -> Result<String> {
    let mut rendered = Vec::with_capacity(segments.len());
    for segment in segments {
        match segment {
            TemplateSegment::Literal(lit) => rendered.push(nix_string(lit)?),
            TemplateSegment::Parts(parts) => {
                let mut rendered_parts = Vec::with_capacity(parts.len());
                for part in parts {
                    match part {
                        SegmentPart::Literal(lit) => {
                            rendered_parts.push(format!("{{ literal = {}; }}", nix_string(lit)?));
                        }
                        SegmentPart::ComparisonVersion => {
                            rendered_parts.push(
                                "{ componentField = { component = \"main\"; field = \"comparisonVersion\"; }; }"
                                    .to_string(),
                            );
                        }
                    }
                }
                rendered.push(format!("{{ parts = [ {} ]; }}", rendered_parts.join(" ")));
            }
        }
    }
    Ok(format!("[\n{}\n]", rendered.join("\n")))
}

fn render_string_list(values: &[String]) -> Result<String> {
    let rendered = values
        .iter()
        .map(|value| nix_string(value))
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("[ {} ]", rendered.join(" ")))
}

fn compute_redirect_hosts(templates: &[ParsedUrlTemplate]) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for template in templates {
        hosts.insert(template.authority.clone());
        if template.authority == "github.com" {
            for gh_host in GITHUB_REDIRECT_HOSTS {
                hosts.insert((*gh_host).to_string());
            }
        }
    }
    hosts.into_iter().collect()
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

