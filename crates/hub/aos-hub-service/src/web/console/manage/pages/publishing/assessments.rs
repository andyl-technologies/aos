//! What automated checks found out about the packages in this registry.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::{alerts, count, decisions, reporters, scans, schedules, tabs};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::problem::{PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};

/// Views of the page, in the order shown.
const VIEWS: &[(&str, &str)] = &[
    ("", "Packages"),
    ("alerts", "Alerts"),
    ("scans", "Scans"),
    ("schedules", "Schedules"),
    ("decisions", "Accepted risks"),
    ("deployments", "Deployment reports"),
];

/// The checks a scan can run: value, label, and what it answers.
pub(super) const CHECKS: &[(&str, &str, &str)] = &[
    (
        "vulnerabilities",
        "Known vulnerabilities",
        "Compares package versions with public security advisories.",
    ),
    (
        "updates",
        "Available updates",
        "Looks for newer versions from the original authors.",
    ),
];

/// Shows the selected view.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let scan = cx.query.get("scan");
    if !scan.is_empty() {
        return scans::detail(cx, scan).await;
    }
    let content = match cx.query.get("view") {
        "alerts" => alerts::list(cx).await?,
        "scans" => scans::list(cx).await?,
        "schedules" => schedules::list(cx).await?,
        "decisions" => decisions::list(cx).await?,
        "deployments" => reporters::view(cx).await?,
        _ => packages(cx).await?,
    };
    Ok(Page::new(
        "Package assessments",
        html! { (tabs(cx, "view", VIEWS)) (content) },
    )
    .lead("Scans check every published package for known vulnerabilities and newer versions.")
    .action_if(
        cx.allows("assessment.scan"),
        ui::button("Scan now", &cx.action_href("scan-start")),
    ))
}

/// Returns the link to one view of the page.
pub(super) fn view_href(cx: &Cx, view: &str) -> String {
    crate::web::console::manage::cx::with_query(&cx.page_href("assessments"), &[("view", view)])
}

/// Returns the checks as form choices.
pub(super) fn check_choices() -> Vec<Choice> {
    CHECKS
        .iter()
        .map(|(value, label, about)| Choice::new(*value, *label).about(*about))
        .collect()
}

/// Names a set of checks for people.
pub(super) fn check_names(profiles: &[String]) -> String {
    profiles
        .iter()
        .map(|profile| check_name(profile))
        .collect::<Vec<_>>()
        .join(", ")
}

fn check_name(profile: &str) -> &str {
    CHECKS
        .iter()
        .find(|(value, _, _)| *value == profile)
        .map_or(profile, |(_, label, _)| label)
}

async fn packages(cx: &Cx) -> Result<Html, PageError> {
    let check = cx.query.get("check");
    let response = cx
        .svc
        .get_assessment_status(
            cx.auth(),
            pb::GetAssessmentStatusRequest {
                registry_slug: cx.registry_slug()?.to_string(),
                profile: check.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let now = aos_hub_model::clock::now_unix_secs();
    let rows: Vec<_> = response
        .heads
        .iter()
        .map(|head| {
            vec![
                html! {
                    a href=(cx.here_with(&[("scan", &head.scan_id), ("package", &head.package_name)])) { (head.package_name) }
                    small { (head.current_version) }
                },
                html! { (check_name(&head.profile)) },
                result(head),
                coverage(&head.coverage_state, head.expires_at, now),
                html! { (ui::time(head.evaluated_at)) },
            ]
        })
        .collect();
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("check", check), ("page", &response.next_page_token)]));
    let first = cx
        .query
        .contains("page")
        .then(|| cx.here_with(&[("check", check)]));

    let (title, about) = if response.inventory_revision == 0 {
        (
            "There's nothing to check yet",
            "Publish a release first. The Hub reads the list of packages and where they come from out of it.",
        )
    } else if check.is_empty() {
        (
            "No scan has finished yet",
            "Run a scan to see vulnerabilities and updates for every package.",
        )
    } else {
        (
            "No results for this check",
            "Run a scan that includes it, or look at all checks.",
        )
    };
    Ok(html! {
        (ui::section("Latest results", "The newest finished result for each package.", html! {
            nav.local-nav aria-label="Filter by check" {
                a href=(cx.here_with(&[])) aria-current=[check.is_empty().then_some("page")] { "All checks" }
                @for (value, label, _) in CHECKS {
                    a href=(cx.here_with(&[("check", value)])) aria-current=[(*value == check).then_some("page")] { (label) }
                }
            }
            (ui::table("Latest results", &["Package", "Check", "Result", "Confidence", "Checked"], &rows, ui::empty(title, about, None)))
            (ui::pager(first.as_deref(), next.as_deref()))
        }))
    })
}

fn result(head: &pb::AssessmentHead) -> Html {
    if head.profile == "updates" {
        return html! {
            @if head.update_count == 0 { (ui::badge(Tone::Good, "Up to date")) }
            @else { (ui::badge(Tone::Busy, &count(head.update_count.into(), "update", "updates"))) }
        };
    }
    html! {
        @if head.vulnerability_count == 0 { (ui::badge(Tone::Good, "None known")) }
        @else {
            (severity(&head.highest_severity))
            small { (count(head.vulnerability_count.into(), "vulnerability", "vulnerabilities")) }
        }
    }
}

/// Renders a severity in words and color.
pub(super) fn severity(level: &str) -> Html {
    let tone = match level {
        "critical" | "high" => Tone::Bad,
        "medium" => Tone::Warn,
        _ => Tone::Quiet,
    };
    let label = match level {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Severity unknown",
    };
    ui::badge(tone, label)
}

/// Says how far a result can be relied on.
fn coverage(state: &str, expires_at: i64, now: i64) -> Html {
    if expires_at > 0 && expires_at <= now {
        return html! { (ui::badge(Tone::Warn, "Out of date")) small { "Scan again for current results." } };
    }
    let (tone, label, about) = match state {
        "complete" => (Tone::Good, "Complete", ""),
        "partial" => (
            Tone::Warn,
            "Partial",
            "Some components couldn't be matched to a known source.",
        ),
        "stale" => (
            Tone::Warn,
            "Based on older data",
            "The advisory data was out of date.",
        ),
        "failed" => (
            Tone::Bad,
            "Incomplete",
            "A data source didn't answer. Scan again later.",
        ),
        _ => (
            Tone::Quiet,
            "Not checked",
            "The package doesn't say where its parts come from.",
        ),
    };
    html! { (ui::badge(tone, label)) @if !about.is_empty() { small { (about) } } }
}

/// Renders everything one scan found, optionally for a single package.
pub(super) async fn findings(cx: &Cx, scan_id: &str, package: &str) -> Result<Html, PageError> {
    let report = cx
        .svc
        .get_assessment(
            cx.auth(),
            pb::GetAssessmentRequest {
                registry_slug: cx.registry_slug()?.to_string(),
                scan_id: scan_id.to_string(),
                assessment_digest: String::new(),
            },
        )
        .await?;
    let now = aos_hub_model::clock::now_unix_secs();
    // Packages with something to act on come first.
    let mut subjects: Vec<_> = report
        .subjects
        .iter()
        .filter(|subject| package.is_empty() || subject.package_name == package)
        .collect();
    subjects.sort_by_key(|subject| {
        (
            std::cmp::Reverse(subject.vulnerabilities.len()),
            std::cmp::Reverse(subject.updates.len()),
        )
    });
    let start = usize::try_from(cx.query.integer("from").unwrap_or_default()).unwrap_or_default();
    let page_size = usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX);
    let end = start.saturating_add(page_size);
    let link = |from: usize| {
        cx.here_with(&[
            ("scan", scan_id),
            ("package", package),
            ("from", &from.to_string()),
        ])
    };

    Ok(html! {
        (ui::section("Summary", "", ui::facts(&[
            ("Packages checked", html! { (report.subjects_total) }),
            ("Vulnerabilities to act on", html! { (report.unresolved_vulnerabilities) }),
            ("Risks already accepted", html! { (report.dispositioned_vulnerabilities) }),
            ("Packages with updates", html! { (report.subjects_with_updates) }),
            ("Packages not fully checked", html! { (report.coverage_gaps) }),
            ("Report fingerprint", ui::hash(&report.assessment_digest)),
        ])))
        @if !package.is_empty() {
            p { "Showing only " strong { (package) } ". " a href=(cx.here_with(&[("scan", scan_id)])) { "Show every package" } }
        }
        @if subjects.is_empty() {
            (ui::empty("No packages in this report", "The scan had nothing to check.", None))
        }
        @for subject in subjects.iter().skip(start).take(page_size) {
            (subject_section(cx, subject, now))
        }
        (ui::pager(
            (start > 0).then(|| link(0)).as_deref(),
            (end < subjects.len()).then(|| link(end)).as_deref(),
        ))
    })
}

fn subject_section(cx: &Cx, subject: &pb::AssessmentSubjectResult, now: i64) -> Html {
    let vulnerabilities: Vec<_> = subject
        .vulnerabilities
        .iter()
        .map(|finding| vulnerability_row(cx, subject, finding))
        .collect();
    let updates: Vec<_> = subject
        .updates
        .iter()
        .map(|update| {
            vec![
                html! { (update.component_name) },
                html! { (update.current_version) },
                html! { strong { (update.candidate_version) } },
                html! { (update.provider) @if !update.candidate_upstream_id.is_empty() { small { (update.candidate_upstream_id) } } },
            ]
        })
        .collect();
    let title = format!("{} {}", subject.package_name, subject.current_version);
    ui::section(
        &title,
        "",
        html! {
            @if vulnerabilities.is_empty() && updates.is_empty() { p { "Nothing to act on." } }
            (ui::table("Vulnerabilities", &["Vulnerability", "Severity", "Component", "Fixed in", "Decision"], &vulnerabilities, html! {}))
            (ui::table("Updates", &["Component", "Current", "Newest", "Source"], &updates, html! {}))
            details.technical {
                summary { "How thoroughly it was checked" }
                ul { @for item in &subject.coverage { li {
                    (check_name(&item.profile)) ": " (coverage(&item.state, 0, now)) " "
                    (item.components_evaluated) " of " (count(item.components_total.into(), "component", "components"))
                    @if !item.reasons.is_empty() { ul { @for reason in &item.reasons { li { (sentence(reason)) } } } }
                } } }
            }
        },
    )
}

fn vulnerability_row(
    cx: &Cx,
    subject: &pb::AssessmentSubjectResult,
    finding: &pb::AssessmentVulnerabilityFinding,
) -> Vec<Html> {
    let target = decisions::finding_key(&finding.advisory_id, &subject.subject_ref);
    let decide = cx.action_href_with(
        "risk-record",
        &[("finding", &target), ("package", &subject.package_name)],
    );
    let reference = finding
        .references
        .iter()
        .find(|reference| reference.starts_with("https://"));
    vec![
        html! {
            @if let Some(url) = reference { a href=(url) rel="noopener noreferrer" { (finding.advisory_id) } } @else { (finding.advisory_id) }
            small { (finding.summary) }
            @if !finding.aliases.is_empty() { small { "Also known as " (finding.aliases.join(", ")) } }
        },
        html! {
            (severity(&finding.severity))
            @if finding.cvss_tenths > 0 { small { "CVSS " (finding.cvss_tenths / 10) "." (finding.cvss_tenths % 10) } }
            @if finding.known_exploited { " " (ui::badge(Tone::Bad, "Used in real attacks")) }
        },
        html! { (finding.component_name) },
        html! { @if finding.fixed_version.is_empty() { span.dim { "No fix yet" } } @else { (finding.fixed_version) } },
        html! {
            @if !finding.disposition_decision.is_empty() { (decisions::label(&finding.disposition_decision)) }
            @else if cx.allows("assessment.disposition.review") { a href=(decide) { "Accept risk" span.sr-only { " of " (finding.advisory_id) } } }
            @else { span.dim { "None" } }
        },
    ]
}
