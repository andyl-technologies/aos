//! Exception reconciliation, OSV JSON export, HTTP client helpers, and terminal scan output.

use super::*;

pub(super) fn collect_snapshot_native_findings(
    snapshot: &AdvisorySnapshotFile,
    inventory: &NativeInventoryFile,
) -> Vec<RawVulnerability> {
    let coords = inventory
        .components
        .iter()
        .map(|c| format!("{}@{}", c.name, c.version))
        .collect::<BTreeSet<_>>();
    let mut output = Vec::new();
    for finding in &snapshot.native_findings {
        if !coords.contains(&finding.component) {
            continue;
        }
        let (package, version) = finding
            .component
            .rsplit_once('@')
            .map_or((finding.component.clone(), String::new()), |(n, v)| {
                (n.to_string(), v.to_string())
            });
        output.push(RawVulnerability {
            id: finding.id.clone(),
            aliases: Vec::new(),
            package,
            version,
            ecosystem: "native".to_string(),
            fixed_version: Some(finding.fixed_version.clone()),
            severity: None,
            summary: Some(finding.source.clone()),
            source: "native-snapshot".to_string(),
        });
    }
    output
}

/// Deduplicates raw vulnerability findings and classifies each against active exceptions.
///
/// # Errors
///
/// Returns an error if any exception entry contains an invalid ISO calendar date.
pub fn evaluate_findings_with_exceptions(
    raw: Vec<RawVulnerability>,
    exceptions: &[AdvisoryExceptionFile],
    today: CalendarDate,
) -> Result<Vec<AdvisoryScanFinding>> {
    // Index exceptions by (id, component) -> (entry, active_within_policy).
    let mut exception_map = BTreeMap::<(String, String), (&AdvisoryExceptionFile, bool)>::new();
    for entry in exceptions {
        let expiry = CalendarDate::parse_iso(&entry.expires_on)?;
        let remaining = expiry.days_since(today);
        let active = (0..=MAX_EXCEPTION_DAYS).contains(&remaining);
        exception_map.insert((entry.id.clone(), entry.component.clone()), (entry, active));
    }

    // Deduplicate findings by (component, canonical_id), merging aliases/metadata.
    let mut merged = BTreeMap::<(String, String), RawVulnerability>::new();
    for item in raw {
        let component = if item.version.is_empty() {
            item.package.clone()
        } else {
            format!("{}@{}", item.package, item.version)
        };
        let key = (component, item.id.clone());
        match merged.get_mut(&key) {
            Some(existing) => {
                for alias in item.aliases {
                    if !existing.aliases.contains(&alias) {
                        existing.aliases.push(alias);
                    }
                }
                existing.aliases.sort();
                if existing.fixed_version.is_none() {
                    existing.fixed_version = item.fixed_version;
                }
                if existing.severity.is_none() {
                    existing.severity = item.severity;
                }
                if existing.summary.is_none() {
                    existing.summary = item.summary;
                }
            }
            None => {
                merged.insert(key, item);
            }
        }
    }

    let mut findings = Vec::with_capacity(merged.len());
    for ((component, _), mut item) in merged {
        item.aliases.sort();
        item.aliases.dedup();

        let mut matched_exception: Option<(&AdvisoryExceptionFile, bool)> = None;
        for candidate_id in
            std::iter::once(item.id.as_str()).chain(item.aliases.iter().map(String::as_str))
        {
            if let Some(&(entry, active)) =
                exception_map.get(&(candidate_id.to_string(), component.clone()))
            {
                matched_exception = Some((entry, active));
                if active {
                    break;
                }
            }
        }

        let (exception_status, exception_owner, exception_expires_on, resolved_by_exception) =
            match matched_exception {
                Some((entry, true)) => (
                    FindingExceptionStatus::Active,
                    Some(entry.owner.clone()),
                    Some(entry.expires_on.clone()),
                    true,
                ),
                Some((entry, false)) => (
                    FindingExceptionStatus::Expired,
                    Some(entry.owner.clone()),
                    Some(entry.expires_on.clone()),
                    false,
                ),
                None => (FindingExceptionStatus::None, None, None, false),
            };

        findings.push(AdvisoryScanFinding {
            id: item.id,
            aliases: item.aliases,
            package: item.package,
            version: item.version,
            component,
            ecosystem: item.ecosystem,
            fixed_version: item.fixed_version,
            severity: item.severity,
            summary: item.summary,
            source: item.source,
            exception_status,
            exception_owner,
            exception_expires_on,
            resolved_by_exception,
        });
    }

    Ok(findings)
}

/// Renders scan findings into standard OSV report JSON consumable by
/// `aos maintain advisory generate-disposition --osv-report`.
///
/// # Errors
///
/// Returns an error if JSON serialization of the rendered OSV report fails.
pub fn render_osv_report_bytes(findings: &[AdvisoryScanFinding]) -> Result<Vec<u8>> {
    let mut by_pkg = BTreeMap::<(String, String, String), Vec<&AdvisoryScanFinding>>::new();
    for finding in findings {
        by_pkg
            .entry((
                finding.ecosystem.clone(),
                finding.package.clone(),
                finding.version.clone(),
            ))
            .or_default()
            .push(finding);
    }

    let packages = by_pkg
        .into_iter()
        .map(|((ecosystem, name, version), vulns)| {
            let vulnerabilities = vulns
                .into_iter()
                .map(|v| {
                    let mut entry = serde_json::json!({
                        "id": v.id,
                        "aliases": v.aliases,
                    });
                    if let Some(obj) = entry.as_object_mut() {
                        if let Some(summary) = &v.summary {
                            obj.insert("summary".to_string(), serde_json::json!(summary));
                        }
                        if let Some(severity) = &v.severity {
                            obj.insert("severity".to_string(), serde_json::json!(severity));
                        }
                        if let Some(fixed) = &v.fixed_version {
                            obj.insert("fixed_version".to_string(), serde_json::json!(fixed));
                        }
                    }
                    entry
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "package": {
                    "name": name,
                    "version": version,
                    "ecosystem": ecosystem,
                },
                "vulnerabilities": vulnerabilities,
            })
        })
        .collect::<Vec<_>>();

    let document = serde_json::json!({
        "results": [
            {
                "packages": packages
            }
        ]
    });
    let mut rendered =
        serde_json::to_string_pretty(&document).context("serializing OSV report JSON")?;
    rendered.push('\n');
    Ok(rendered.into_bytes())
}

// ---------------------------------------------------------------------------
// HTTP client safety & helpers
// ---------------------------------------------------------------------------

pub(super) fn validate_api_base_url(raw: &str, label: &str) -> Result<Url> {
    let mut normalized = raw.trim().to_string();
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    let url = Url::parse(&normalized).with_context(|| format!("parsing {label} API URL"))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        bail!("{label} API URL must use HTTPS (or loopback HTTP for local testing): {raw:?}");
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        bail!("{label} API URL must not include credentials or fragments");
    }
    Ok(url)
}

pub(super) fn build_api_client(base_url: &Url) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let same_origin = attempt.previous().first().is_none_or(|initial| {
                initial.scheme() == attempt.url().scheme()
                    && initial.host_str() == attempt.url().host_str()
                    && initial.port_or_known_default() == attempt.url().port_or_known_default()
            });
            if attempt.previous().len() >= 3 || !same_origin {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }));
    if matches!(
        base_url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]")
    ) {
        builder = builder.no_proxy();
    }
    builder.build().context("constructing advisory HTTP client")
}

pub(super) async fn read_bounded_http_body(
    response: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > u64::try_from(max_bytes).unwrap_or(u64::MAX))
    {
        bail!("{label} response exceeds {max_bytes} bytes");
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {label} response body"))?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{label} response exceeds {max_bytes} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(super) fn read_optional_token(env_name: &str) -> Result<Option<String>> {
    if env_name.trim().is_empty()
        || !env_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        bail!("invalid token environment variable name {env_name:?}");
    }
    Ok(std::env::var(env_name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()))
}

/// Renders an [`AdvisoryScanReport`] as a human-readable summary table.
pub fn render_scan_human(report: &AdvisoryScanReport, _screen_reader: bool, printer: &Printer) {
    printer.header("AOS Dependency Advisory Scan");
    printer.kv("Date (UTC)", &report.today);
    printer.kv("Mode", &report.mode);
    printer.kv("Input", &report.input_source);
    printer.kv("Packages scanned", &report.packages_scanned.to_string());
    printer.kv(
        "Findings",
        &format!(
            "{} total ({} unresolved, {} excepted)",
            report.total_findings, report.unresolved_count, report.excepted_count
        ),
    );
    if let Some(output) = &report.output_report {
        printer.kv("OSV report", output);
    }

    if report.findings.is_empty() {
        printer.success("No vulnerabilities found");
        return;
    }

    printer.plain("");
    printer.plain(&format!(
        "  {:<22} {:<20} {:<24} {:<12} {:<10} {}",
        "ADVISORY", "ALIASES", "PACKAGE", "FIXED", "SEVERITY", "EXCEPTION"
    ));
    for finding in &report.findings {
        let aliases = if finding.aliases.is_empty() {
            "-".to_string()
        } else {
            finding.aliases.join(",")
        };
        let fixed = finding.fixed_version.as_deref().unwrap_or("-");
        let severity = finding.severity.as_deref().unwrap_or("-");
        let exception = match finding.exception_status {
            FindingExceptionStatus::Active => format!(
                "active (exp {})",
                finding.exception_expires_on.as_deref().unwrap_or("?")
            ),
            FindingExceptionStatus::Expired => format!(
                "EXPIRED ({})",
                finding.exception_expires_on.as_deref().unwrap_or("?")
            ),
            FindingExceptionStatus::None => "UNRESOLVED".to_string(),
        };
        printer.plain(&format!(
            "  {:<22} {:<20} {:<24} {:<12} {:<10} {}",
            escape_terminal(&finding.id, 64),
            escape_terminal(&aliases, 64),
            escape_terminal(&finding.component, 64),
            escape_terminal(fixed, 32),
            escape_terminal(severity, 32),
            escape_terminal(&exception, 64),
        ));
    }

    if report.unresolved_count > 0 {
        printer.plain("");
        printer.error(&format!(
            "{} unresolved vulnerabilities require upgrade or bounded security exception",
            report.unresolved_count
        ));
    } else {
        printer.plain("");
        printer.success("All reported findings are covered by active bounded exceptions");
    }
}

