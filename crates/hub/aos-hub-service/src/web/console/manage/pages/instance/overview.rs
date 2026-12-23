//! What needs an administrator's attention, and the state of the instance.
//!
//! Every item comes from live state. A check that fails is reported as such
//! instead of hiding the rest, because this is the page people open when
//! something is wrong.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::access;
use super::defaults;
use super::identity;
use super::routes;
use super::settings;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::pages::Page;
use crate::web::console::manage::problem::{PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};

const INSTANCE: &str = "instance";

/// One thing an administrator may want to act on.
struct Finding {
    tone: Tone,
    title: String,
    about: String,
    /// Label and address of the page that resolves it.
    action: (String, String),
}

/// What one area found.
type Checked = Result<Vec<Finding>, RpcError>;

/// Renders attention items, settings, and maintenance.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let (first_wave, second_wave) = futures_util::future::join(
        futures_util::future::join4(
            settings::load(cx),
            bindings(cx),
            routes::instance_domains(cx),
            routes::instance_endpoints(cx),
        ),
        futures_util::future::join5(
            gateways(cx),
            container_routes(cx),
            operations(cx),
            registries(cx),
            administrators(cx),
        ),
    )
    .await;
    let (current, bindings_res, domains_res, endpoints_res) = first_wave;
    let (gateways_res, routes_res, operations_res, registries_res, admins_res) = second_wave;
    let current = current?;
    let settings = &current.values;

    let domain_hosts = domains_res.as_deref().ok().map(routes::hostnames);
    let domains_checked = domains_res.map(|list| domain_findings(cx, list));
    let endpoints_checked = match (endpoints_res, domain_hosts.as_ref()) {
        (Ok(list), Some(hosts)) => Ok(endpoint_findings(cx, list, hosts)),
        (Ok(list), None) => Ok(endpoint_findings(
            cx,
            list,
            &std::collections::BTreeMap::new(),
        )),
        (Err(error), _) => Err(error),
    };

    let checks = [
        ("storage", bindings_res),
        ("domains", domains_checked),
        ("endpoints", endpoints_checked),
        ("gateways", gateways_res),
        ("container routes", routes_res),
        ("operations", operations_res),
        ("registries", registries_res),
        ("administrators", admins_res),
    ];

    let mut findings = Vec::new();
    let mut unchecked = Vec::new();
    for (noun, checked) in checks {
        match checked {
            Ok(found) => findings.extend(found),
            Err(_) => unchecked.push(noun),
        }
    }
    if settings.signup_policy == "open" && settings.signup_domains.is_empty() {
        findings.push(Finding {
            tone: Tone::Warn,
            title: "Open sign-up".into(),
            about: "Open sign-up enabled. Restrict email domains or require invites.".into(),
            action: ("Restrict sign-up".into(), cx.action_href("signup-policy")),
        });
    }
    // Failures first; order within a severity follows the checks above.
    findings.sort_by_key(|finding| finding.tone != Tone::Bad);

    let title = if settings.site_title.is_empty() {
        "Instance"
    } else {
        &settings.site_title
    };
    let body = html! {
        (attention(&findings, &unchecked))
        (ui::section("Settings", ui::facts(&[
            ("Sign-up", html! { a href=(cx.page_href("identity")) { (identity::policy_label(&settings.signup_policy)) } }),
            ("Password sign-in", html! { a href=(cx.page_href("identity")) { @if settings.password_login { "Enabled" } @else { "Disabled" } } }),
            ("Default crawl policy", html! { a href=(cx.page_href("resource-defaults")) { (defaults::policy_label(&settings.default_crawl_policy)) } }),
            ("Announcement", html! { a href=(cx.page_href("branding")) { @if settings.announcement.is_empty() { "None" } @else { "Active" } } }),
        ])))
        (ui::section_with("Maintenance",
            ui::button("Run maintenance", &cx.action_href("maintenance-run")),
            html! { p { a href=(cx.page_href("operations")) { "View operations" } } }))
        details.technical {
            summary { "Technical details" }
            p { "Settings version " code { (current.version) } }
        }
    };
    let mut page = Page::new(title, body);
    if !settings.tagline.is_empty() {
        page = page.lead(&settings.tagline);
    }
    Ok(page)
}

fn attention(findings: &[Finding], unchecked: &[&str]) -> Html {
    ui::section(
        "Needs attention",
        html! {
            @if findings.is_empty() && unchecked.is_empty() {
                p { (ui::badge(Tone::Good, "All clear")) }
            }
            @if !findings.is_empty() {
                ul {
                    @for finding in findings {
                        li {
                            (ui::badge(finding.tone, if finding.tone == Tone::Bad { "Problem" } else { "Warning" }))
                            " " strong { (finding.title) }
                            p { (finding.about) " " a href=(finding.action.1) { (finding.action.0) } }
                        }
                    }
                }
            }
            @if !unchecked.is_empty() {
                p { (ui::badge(Tone::Warn, "Unchecked")) " Couldn't check " (unchecked.join(", ")) ". Reload to retry." }
            }
        },
    )
}

/// Builds findings for resources whose recorded state is a failure.
fn failing(
    items: Vec<(String, String, String)>,
    noun: &str,
    advice: &str,
    href: &str,
) -> Vec<Finding> {
    items
        .into_iter()
        .filter(|(_, state, _)| matches!(Tone::of(state), Tone::Bad | Tone::Warn))
        .map(|(name, state, error)| Finding {
            tone: Tone::of(&state),
            title: format!("{name}: {}", ui::humanize(&state).to_lowercase()),
            about: if error.is_empty() {
                advice.to_string()
            } else {
                sentence(&error)
            },
            action: (format!("Open {noun}"), href.to_string()),
        })
        .collect()
}

async fn bindings(cx: &Cx) -> Checked {
    let bindings = collect(|page_token| async move {
        cx.svc
            .list_bindings_v1(
                cx.auth(),
                pb::ListBindingsRequest {
                    owner_scope_key: INSTANCE.into(),
                    page_size: PAGE_SIZE,
                    page_token,
                    include_granted: false,
                },
            )
            .await
            .map(|page| (page.bindings, page.next_page_token))
    })
    .await?;
    let href = cx.page_href("storage");
    if bindings.is_empty() {
        return Ok(vec![Finding {
            tone: Tone::Warn,
            title: "No shared storage".into(),
            about: "Organizations require their own storage until shared storage is added.".into(),
            action: ("Add storage".into(), cx.page_href("storage-new")),
        }]);
    }
    let items = bindings
        .into_iter()
        .map(|binding| {
            let health = binding.health.unwrap_or_default();
            let name = binding.spec.map_or(binding.stable_id, |spec| spec.name);
            (name, health.state, health.error)
        })
        .collect();
    let advice = "Last storage check failed.";
    Ok(failing(items, "storage", advice, &href))
}

fn domain_findings(cx: &Cx, domains: Vec<pb::Domain>) -> Vec<Finding> {
    let href = cx.page_href("domains");
    let mut findings = Vec::new();
    for domain in domains {
        let observed = domain.observed.unwrap_or_default();
        let dns = Tone::of(&observed.dns_state) == Tone::Bad;
        let items = vec![(
            domain.hostname,
            // One entry per domain: DNS has to work before a certificate can.
            if dns {
                observed.dns_state
            } else {
                observed.certificate_state
            },
            observed.error,
        )];
        let advice = if dns {
            "DNS records do not point to this Hub."
        } else {
            "TLS certificate check failed."
        };
        findings.extend(failing(items, "domains", advice, &href));
    }
    findings
}

fn endpoint_findings(
    cx: &Cx,
    endpoints: Vec<pb::Endpoint>,
    hosts: &std::collections::BTreeMap<String, String>,
) -> Vec<Finding> {
    let items = endpoints
        .into_iter()
        .map(|endpoint| {
            let name = routes::endpoint_address(&endpoint, hosts);
            let observed = endpoint.observed.unwrap_or_default();
            (name, observed.state, observed.error)
        })
        .collect();
    let advice = "Last endpoint health check failed.";
    failing(items, "endpoints", advice, &cx.page_href("endpoints"))
}

async fn gateways(cx: &Cx) -> Checked {
    let gateways = collect(|page_token| async move {
        cx.svc
            .list_gateways(
                cx.auth(),
                pb::ListGatewaysRequest {
                    owner_scope_key: INSTANCE.into(),
                    page_size: PAGE_SIZE,
                    page_token,
                    ..Default::default()
                },
            )
            .await
            .map(|page| (page.gateways, page.next_page_token))
    })
    .await?;
    let items = gateways
        .into_iter()
        .filter(|gateway| gateway.enabled)
        .map(|gateway| {
            (
                "Gateway".to_string(),
                gateway.reconciliation_state,
                gateway.reconciliation_error,
            )
        })
        .collect();
    let advice = "Gateway configuration failed to reconcile.";
    Ok(failing(
        items,
        "gateways",
        advice,
        &cx.page_href("gateways"),
    ))
}

async fn container_routes(cx: &Cx) -> Checked {
    let routes = routes::all(cx).await?;
    let findings = routes
        .iter()
        .filter(|route| routes::is_enabled(route) && !route.ready)
        .map(|route| Finding {
            tone: Tone::Warn,
            title: format!("{} not ready", routes::host(route)),
            about: "Endpoint check failed; container pulls may fail.".into(),
            action: ("View routes".into(), cx.page_href("container-routes")),
        })
        .collect();
    Ok(findings)
}

/// Reports failed operations, without counting past the first page.
async fn operations(cx: &Cx) -> Checked {
    let response = cx
        .svc
        .list_operations(
            cx.auth(),
            pb::ListOperationsRequest {
                target: None,
                state: "failed".into(),
                page_size: PAGE_SIZE,
                page_token: String::new(),
                authorization_scope_key: INSTANCE.into(),
            },
        )
        .await?;
    let count = response.operations.len();
    if count == 0 {
        return Ok(Vec::new());
    }
    let amount = match (count, response.next_page_token.is_empty()) {
        (1, true) => "1 failed operation".to_string(),
        (count, true) => format!("{count} failed operations"),
        (count, false) => format!("{count}+ failed operations"),
    };
    let href = format!("{}?state=failed", cx.page_href("operations"));
    Ok(vec![Finding {
        tone: Tone::Bad,
        title: amount,
        about: "Inspect failures and retry after resolving.".into(),
        action: ("View operations".into(), href),
    }])
}

async fn registries(cx: &Cx) -> Checked {
    let registries = routes::all_registries(cx).await?;
    let findings = registries
        .iter()
        .filter(|registry| registry.index_state == "failed")
        .map(|registry| Finding {
            tone: Tone::Bad,
            title: format!("{} index failed", registry.slug),
            about: "Visitors see the last valid catalog.".into(),
            action: (
                "Open registry".into(),
                format!("/{}/-/settings", registry.slug),
            ),
        })
        .collect();
    Ok(findings)
}

async fn administrators(cx: &Cx) -> Checked {
    let owners = access::human_owners(&access::members_at(cx, INSTANCE).await?);
    let findings = if owners == 1 {
        vec![Finding {
            tone: Tone::Warn,
            title: "Single owner".into(),
            about: "Single owner. Add a second to prevent lockout.".into(),
            action: (
                "Add owner".into(),
                cx.action_href_with("access-grant", &[("role", "owner")]),
            ),
        }]
    } else {
        Vec::new()
    };
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_failing_states_become_findings() {
        let item = |state: &str, error: &str| ("b".into(), state.into(), error.into());
        let items = vec![
            item("healthy", ""),
            item("pending", ""),
            item("failed", "bucket is missing"),
        ];
        let findings = failing(items, "storage", "advice", "/x");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].about, "Bucket is missing.");
    }

    #[test]
    fn a_failed_check_is_never_shown_as_all_clear() {
        let markup = attention(&[], &["domains"]).into_string();
        assert!(!markup.contains("All clear"));
        assert!(markup.contains("Couldn't check domains"));
    }
}
