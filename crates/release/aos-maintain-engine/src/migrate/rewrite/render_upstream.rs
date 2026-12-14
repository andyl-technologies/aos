//! Nix expression rendering for `mkGithubUpstream` and full `mkUpstream` bindings.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::options::MaintainMigrateRisk;

use super::super::ast::nix_string;
use super::super::{
    DiscoverySpec, GITHUB_REDIRECT_HOSTS, ParsedUrlTemplate, SegmentPart, SeriesSpec,
    TemplateSegment, risk_name,
};

pub(super) struct UpstreamRenderSpec<'a> {
    pub(super) unit_id: &'a str,
    pub(super) family: &'a str,
    pub(super) stream: &'a str,
    pub(super) owner: &'a str,
    pub(super) version: &'a str,
    pub(super) discovery: &'a DiscoverySpec,
    pub(super) repology: Option<&'a str>,
    pub(super) series: Option<SeriesSpec>,
    pub(super) version_scheme: &'a str,
    pub(super) risk_floor: MaintainMigrateRisk,
    pub(super) explicit_risk: bool,
    pub(super) templates: &'a [ParsedUrlTemplate],
    pub(super) hash: &'a str,
}

pub(super) fn render_github_upstream(spec: &UpstreamRenderSpec<'_>) -> Result<String> {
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

pub(super) fn render_full_upstream(spec: &UpstreamRenderSpec<'_>) -> Result<String> {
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
