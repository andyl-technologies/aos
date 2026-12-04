//! Live OSV and GitHub Security Advisory (GHSA) HTTP query clients.

use super::*;

#[derive(Serialize)]
pub(super) struct OsvQueryBatchRequest {
    queries: Vec<OsvQueryItem>,
}

#[derive(Serialize)]
pub(super) struct OsvQueryItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    package: OsvQueryPackage,
}

#[derive(Serialize)]
pub(super) struct OsvQueryPackage {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct OsvQueryBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResultSlot>,
}

#[derive(Deserialize)]
pub(super) struct OsvBatchResultSlot {
    #[serde(default)]
    vulns: Vec<OsvBatchVulnStub>,
}

#[derive(Deserialize)]
pub(super) struct OsvBatchVulnStub {
    id: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct OsvVulnDetail {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
    #[serde(default)]
    affected: Vec<OsvAffectedEntry>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct OsvSeverityEntry {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    score: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct OsvAffectedEntry {
    #[serde(default)]
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct OsvAffectedPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct OsvRange {
    #[serde(default)]
    events: Vec<OsvRangeEvent>,
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct OsvRangeEvent {
    #[serde(default)]
    fixed: Option<String>,
}

pub(super) async fn query_osv_live(
    client: &reqwest::Client,
    base_url: &Url,
    packages: &[ScanPackage],
) -> Result<Vec<RawVulnerability>> {
    if packages.is_empty() {
        return Ok(Vec::new());
    }

    let batch_url = base_url
        .join("v1/querybatch")
        .context("constructing OSV querybatch URL")?;

    // Map each package index -> returned vulnerability IDs.
    let mut matched: Vec<(&ScanPackage, String)> = Vec::new();
    let mut unique_ids = BTreeSet::new();

    for chunk in packages.chunks(OSV_BATCH_CHUNK_SIZE) {
        let queries = chunk
            .iter()
            .map(|pkg| {
                if let Some(purl) = &pkg.purl {
                    OsvQueryItem {
                        version: None,
                        package: OsvQueryPackage {
                            name: None,
                            ecosystem: None,
                            purl: Some(purl.clone()),
                        },
                    }
                } else {
                    OsvQueryItem {
                        version: Some(pkg.version.clone()),
                        package: OsvQueryPackage {
                            name: Some(pkg.name.clone()),
                            ecosystem: pkg.ecosystem.clone(),
                            purl: None,
                        },
                    }
                }
            })
            .collect::<Vec<_>>();

        let request_body = OsvQueryBatchRequest { queries };
        let response = client
            .post(batch_url.clone())
            .header(USER_AGENT, USER_AGENT_VALUE)
            .header(ACCEPT, "application/json")
            .json(&request_body)
            .send()
            .await
            .context("sending OSV querybatch request")?;
        let status = response.status();
        if !status.is_success() {
            bail!("OSV querybatch returned HTTP {status}");
        }
        let bytes =
            read_bounded_http_body(response, MAX_BATCH_RESPONSE_BYTES, "OSV querybatch").await?;
        let batch: OsvQueryBatchResponse =
            serde_json::from_slice(&bytes).context("parsing OSV querybatch response")?;

        if batch.results.len() != chunk.len() {
            bail!(
                "OSV querybatch returned {} results for {} queried packages",
                batch.results.len(),
                chunk.len()
            );
        }

        for (pkg, slot) in chunk.iter().zip(batch.results) {
            for vuln in slot.vulns {
                let id = vuln.id.trim().to_string();
                if !id.is_empty() {
                    unique_ids.insert(id.clone());
                    matched.push((pkg, id));
                }
            }
        }
    }

    // Fetch full vulnerability details once per unique advisory ID.
    let mut details = BTreeMap::<String, OsvVulnDetail>::new();
    for id in &unique_ids {
        let detail = fetch_osv_vuln_detail(client, base_url, id).await?;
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
        let fixed_version = extract_osv_fixed_version(detail, &pkg.name);
        let severity = extract_osv_severity(detail);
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

pub(super) async fn fetch_osv_vuln_detail(
    client: &reqwest::Client,
    base_url: &Url,
    vuln_id: &str,
) -> Result<OsvVulnDetail> {
    if vuln_id.is_empty()
        || vuln_id.len() > 256
        || vuln_id.contains('/')
        || vuln_id.contains('\\')
        || vuln_id.contains("..")
        || vuln_id.bytes().any(|b| b.is_ascii_control())
    {
        bail!("refusing to fetch malformed OSV vulnerability ID {vuln_id:?}");
    }
    let mut url = base_url.clone();
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("OSV API base URL cannot accept path segments"))?;
        segments.pop_if_empty();
        segments.push("v1");
        segments.push("vulns");
        segments.push(vuln_id);
    }

    let response = client
        .get(url)
        .header(USER_AGENT, USER_AGENT_VALUE)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("fetching OSV vulnerability {vuln_id}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("OSV vulnerability lookup for {vuln_id} returned HTTP {status}");
    }
    let bytes = read_bounded_http_body(
        response,
        MAX_VULN_RESPONSE_BYTES,
        "OSV vulnerability detail",
    )
    .await?;
    let detail: OsvVulnDetail = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing OSV vulnerability detail for {vuln_id}"))?;
    Ok(detail)
}

pub(super) fn extract_osv_fixed_version(detail: &OsvVulnDetail, package_name: &str) -> Option<String> {
    let mut preferred = None;
    let mut fallback = None;
    for affected in &detail.affected {
        let name_matches = affected
            .package
            .as_ref()
            .is_some_and(|pkg| pkg.name.eq_ignore_ascii_case(package_name));
        for range in &affected.ranges {
            for event in &range.events {
                if let Some(fixed) = &event.fixed
                    && !fixed.trim().is_empty()
                {
                    if name_matches && preferred.is_none() {
                        preferred = Some(fixed.clone());
                    } else if fallback.is_none() {
                        fallback = Some(fixed.clone());
                    }
                }
            }
        }
    }
    preferred.or(fallback)
}

pub(super) fn extract_osv_severity(detail: &OsvVulnDetail) -> Option<String> {
    if let Some(db_sev) = detail
        .database_specific
        .as_ref()
        .and_then(|obj| obj.get("severity"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(db_sev.to_ascii_uppercase());
    }
    detail.severity.first().map(|entry| {
        if entry.kind.is_empty() {
            entry.score.clone()
        } else {
            format!("{}:{}", entry.kind, entry.score)
        }
    })
}

// ---------------------------------------------------------------------------
// Live GitHub Advisory Database (GHSA) client
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Finding deduplication, exception matching & OSV report serialization
// ---------------------------------------------------------------------------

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

