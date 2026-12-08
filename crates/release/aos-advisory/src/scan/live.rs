//! Live OSV and GitHub Security Advisory (GHSA) HTTP query adapters.

use super::*;

pub(super) async fn query_osv_live(
    client: &reqwest::Client,
    base_url: &Url,
    packages: &[ScanPackage],
) -> Result<Vec<RawVulnerability>> {
    if packages.is_empty() {
        return Ok(Vec::new());
    }

    let queries: Vec<OsvQueryItem> = packages
        .iter()
        .map(|pkg| {
            if let Some(purl) = &pkg.purl {
                OsvQueryItem::by_purl(purl.clone())
            } else {
                OsvQueryItem::by_ecosystem(
                    pkg.name.clone(),
                    pkg.ecosystem.clone(),
                    pkg.version.clone(),
                )
            }
        })
        .collect();

    let osv = OsvClient::new(client.clone(), base_url.clone());
    let batch_results = osv.query_batch(&queries).await?;

    let mut matched: Vec<(&ScanPackage, String)> = Vec::new();
    let mut unique_ids = BTreeSet::new();
    for (pkg, ids) in packages.iter().zip(batch_results) {
        for id in ids {
            unique_ids.insert(id.clone());
            matched.push((pkg, id));
        }
    }

    // Fetch full vulnerability details once per unique advisory ID.
    let mut details = BTreeMap::new();
    for id in &unique_ids {
        let detail = osv.fetch_vuln_detail(id).await?;
        details.insert(id.clone(), detail);
    }

    let mut findings = Vec::with_capacity(matched.len());
    for (pkg, id) in matched {
        let Some(detail) = details.get(&id) else {
            continue;
        };
        let ecosystem = pkg
            .ecosystem
            .clone()
            .or_else(|| {
                detail
                    .affected
                    .iter()
                    .find_map(|a| a.package.as_ref().map(|p| p.ecosystem.clone()))
                    .filter(|e| !e.is_empty())
            })
            .unwrap_or_else(|| "osv".to_string());
        let fixed_version = extract_fixed_version(detail, &pkg.name);
        let severity = extract_severity(detail);
        let mut aliases = detail.aliases.clone();
        aliases.sort();
        aliases.dedup();
        findings.push(RawVulnerability {
            id: detail.id.clone(),
            aliases,
            package: pkg.name.clone(),
            version: pkg.version.clone(),
            ecosystem,
            fixed_version,
            severity,
            summary: detail.summary.clone(),
            source: "osv".to_string(),
        });
    }

    Ok(findings)
}

// Live GitHub Advisory Database (GHSA) client.

#[derive(Deserialize)]
pub(super) struct GhsaAdvisory {
    ghsa_id: String,
    #[serde(default)]
    cve_id: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    vulnerabilities: Vec<GhsaVulnerability>,
}

#[derive(Deserialize)]
pub(super) struct GhsaVulnerability {
    #[serde(default)]
    package: Option<GhsaPackage>,
    #[serde(default)]
    first_patched_version: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct GhsaPackage {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

pub(super) async fn query_ghsa_live(
    client: &reqwest::Client,
    base_url: &Url,
    packages: &[ScanPackage],
    token: Option<&str>,
) -> Result<Vec<RawVulnerability>> {
    let mut findings = Vec::new();
    for pkg in packages {
        let mut url = base_url
            .join("advisories")
            .context("constructing GitHub Advisory API URL")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("affects", &format!("{}@{}", pkg.name, pkg.version));
            if let Some(ghsa_eco) = pkg.ecosystem.as_deref().and_then(ghsa_ecosystem_name) {
                query.append_pair("ecosystem", ghsa_eco);
            }
            query.append_pair("per_page", "100");
        }

        let mut request = client
            .get(url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(secret) = token {
            request = request.bearer_auth(secret);
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("querying GitHub Advisory Database for {}", pkg.name))?;
        let status = response.status();
        if !status.is_success() {
            bail!(
                "GitHub Advisory Database query for {} returned HTTP {status}",
                pkg.name
            );
        }
        let bytes =
            read_bounded_http_body(response, MAX_GHSA_RESPONSE_BYTES, "GHSA advisories").await?;
        let advisories: Vec<GhsaAdvisory> =
            serde_json::from_slice(&bytes).context("parsing GitHub Advisory Database response")?;

        for advisory in advisories {
            if advisory.ghsa_id.trim().is_empty() {
                continue;
            }
            let matching_vuln = advisory.vulnerabilities.iter().find(|v| {
                v.package
                    .as_ref()
                    .is_some_and(|p| p.name.eq_ignore_ascii_case(&pkg.name))
            });
            let ecosystem = pkg
                .ecosystem
                .clone()
                .or_else(|| {
                    matching_vuln
                        .and_then(|v| v.package.as_ref())
                        .map(|p| p.ecosystem.clone())
                        .filter(|e| !e.is_empty())
                })
                .unwrap_or_else(|| "ghsa".to_string());
            let fixed_version = matching_vuln
                .and_then(|v| v.first_patched_version.clone())
                .filter(|v| !v.trim().is_empty());
            let mut aliases = Vec::new();
            if let Some(cve) = advisory.cve_id.filter(|s| !s.trim().is_empty()) {
                aliases.push(cve);
            }
            findings.push(RawVulnerability {
                id: advisory.ghsa_id,
                aliases,
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                ecosystem,
                fixed_version,
                severity: advisory.severity.map(|s| s.to_ascii_uppercase()),
                summary: advisory.summary,
                source: "ghsa".to_string(),
            });
        }
    }
    Ok(findings)
}

pub(super) fn ghsa_ecosystem_name(ecosystem: &str) -> Option<&'static str> {
    match ecosystem {
        "crates.io" | "cargo" => Some("rust"),
        "Go" | "go" => Some("go"),
        "PyPI" | "pip" => Some("pip"),
        "npm" => Some("npm"),
        "Maven" | "maven" => Some("maven"),
        "NuGet" | "nuget" => Some("nuget"),
        "RubyGems" | "rubygems" => Some("rubygems"),
        "Packagist" | "composer" => Some("composer"),
        _ => None,
    }
}

// Conversion from OSV findings to raw vulnerability records.

pub(super) fn osv_finding_to_raw(finding: OsvFinding) -> RawVulnerability {
    let (package, version) = finding
        .component
        .rsplit_once('@')
        .map_or((finding.component.clone(), String::new()), |(n, v)| {
            (n.to_string(), v.to_string())
        });
    RawVulnerability {
        id: finding.id,
        aliases: finding.aliases,
        package,
        version,
        ecosystem: finding.ecosystem,
        fixed_version: None,
        severity: None,
        summary: None,
        source: "osv-report".to_string(),
    }
}

