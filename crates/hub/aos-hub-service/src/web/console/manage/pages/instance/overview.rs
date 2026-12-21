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

/// What one area found, plus how many resources it has.
type Checked = Result<(usize, Vec<Finding>), RpcError>;

/// Renders attention items, settings at a glance, and shared infrastructure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let current = settings::load(cx).await?;
    let settings = &current.values;

    let areas = [
        ("bindings", "Storage", "storage", bindings(cx).await),
        ("domains", "Domains", "domains", domains(cx).await),
        (
            "network policies",
            "Network policies",
            "boundaries",
            policies(cx).await,
        ),
        ("endpoints", "Endpoints", "endpoints", endpoints(cx).await),
        ("gateways", "Gateways", "gateways", gateways(cx).await),
        (
            "container routes",
            "Container routes",
            "container-routes",
            container_routes(cx).await,
        ),
    ];
    let other = [
        ("background work", operations(cx).await),
        ("registries", registries(cx).await),
        ("administrators", administrators(cx).await),
    ];

    let mut findings = Vec::new();
    let mut unchecked = Vec::new();
    let mut inventory = Vec::new();
    for (noun, label, page, checked) in areas {
        match checked {
            Ok((count, found)) => {
                findings.extend(found);
                inventory.push((label, page, Some(count)));
            }
            Err(_) => {
                unchecked.push(noun);
                inventory.push((label, page, None));
            }
        }
    }
    for (noun, checked) in other {
        match checked {
            Ok((_, found)) => findings.extend(found),
            Err(_) => unchecked.push(noun),
        }
    }
    if settings.signup_policy == "open" && settings.signup_domains.is_empty() {
        findings.push(Finding {
            tone: Tone::Warn,
            title: "Anyone can sign up".into(),
            about: "Any email address can create an organization. Limit it to domains you trust, unless this is a public Hub.".into(),
            action: ("Review sign-up".into(), cx.action_href("signup-policy")),
        });
    }
    // Failures first; order within a severity follows the areas above.
    findings.sort_by_key(|finding| finding.tone != Tone::Bad);

    let title = if settings.site_title.is_empty() {
        "Instance settings"
    } else {
        &settings.site_title
    };
    let body = html! {
        (attention(&findings, &unchecked))
        (ui::section("Settings at a glance", "", ui::facts(&[
            ("Who can join", html! { a href=(cx.page_href("identity")) { (identity::policy_label(&settings.signup_policy)) } }),
            ("Passwords", html! { a href=(cx.page_href("identity")) { @if settings.password_login { "Allowed" } @else { "Turned off" } } }),
            ("Cache list for signed-out visitors", html! { a href=(cx.page_href("resource-defaults")) { @if settings.caches_public { "Shown" } @else { "Hidden" } } }),
            ("Crawling, for new registries", html! { a href=(cx.page_href("resource-defaults")) { (defaults::policy_label(&settings.default_crawl_policy)) } }),
            ("Announcement", html! { a href=(cx.page_href("branding")) { @if settings.announcement.is_empty() { "None" } @else { "Showing" } } }),
        ])))
        (infrastructure(cx, &inventory))
        (ui::section_with("Maintenance", "The Hub checks itself, recovers interrupted uploads, and cleans up on a schedule.",
            ui::button_secondary("Run maintenance now", &cx.action_href("maintenance-run")),
            html! { p { a href=(cx.page_href("operations")) { "See background work" } } }))
        details.technical {
            summary { "Technical details" }
            p { "Settings version " code { (current.version) } }
        }
    };
    let lead = if settings.tagline.is_empty() {
        "Settings and shared infrastructure for everyone who uses this Hub."
    } else {
        &settings.tagline
    };
    Ok(Page::new(title, body).lead(lead))
}

fn attention(findings: &[Finding], unchecked: &[&str]) -> Html {
    ui::section(
        "Needs attention",
        "",
        html! {
            @if findings.is_empty() && unchecked.is_empty() {
                p { (ui::badge(Tone::Good, "All clear")) " Nothing needs your attention." }
            }
            @if !findings.is_empty() {
                ul {
                    @for finding in findings {
                        li {
                            (ui::badge(finding.tone, if finding.tone == Tone::Bad { "Problem" } else { "Worth a look" }))
                            " " strong { (finding.title) }
                            p { (finding.about) " " a href=(finding.action.1) { (finding.action.0) } }
                        }
                    }
                }
            }
            @if !unchecked.is_empty() {
                p { (ui::badge(Tone::Warn, "Not checked")) " Couldn't check " (unchecked.join(", ")) ". Reload the page to try again." }
            }
        },
    )
}

fn infrastructure(cx: &Cx, inventory: &[(&str, &str, Option<usize>)]) -> Html {
    let rows: Vec<Vec<Html>> = inventory
        .iter()
        .map(|(label, page, count)| {
            vec![
                html! { a href=(cx.page_href(page)) { (label) } },
                html! { (infrastructure_about(page)) },
                html! { @match count { Some(count) => (count), None => span.dim { "Unknown" } } },
            ]
        })
        .collect();
    ui::section(
        "Shared infrastructure",
        "Storage and addresses this Hub owns and can share with organizations.",
        html! {
            (ui::table("Shared infrastructure", &["Part", "What it is", "Set up"], &rows, html! {}))
            p { a href=(cx.page_href("defaults")) { "Choose which of these new registries and caches use" } }
        },
    )
}

fn infrastructure_about(page: &str) -> &'static str {
    match page {
        "storage" => "Where files are kept.",
        "domains" => "Web addresses you own.",
        "boundaries" => "Which networks may connect.",
        "endpoints" => "Where the Hub answers requests.",
        "gateways" => "Direct paths from storage to an endpoint.",
        _ => "One address for container images from every registry.",
    }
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
    let count = bindings.len();
    let href = cx.page_href("storage");
    if count == 0 {
        return Ok((
            0,
            vec![Finding {
                tone: Tone::Warn,
                title: "No shared storage yet".into(),
                about:
                    "Organizations need their own storage until you connect some for them to share."
                        .into(),
                action: ("Connect storage".into(), cx.page_href("storage-new")),
            }],
        ));
    }
    let items = bindings
        .into_iter()
        .map(|binding| {
            let health = binding.health.unwrap_or_default();
            let name = binding.spec.map_or(binding.stable_id, |spec| spec.name);
            (name, health.state, health.error)
        })
        .collect();
    let advice = "The Hub couldn't use this storage when it last checked.";
    Ok((count, failing(items, "storage", advice, &href)))
}

async fn domains(cx: &Cx) -> Checked {
    let domains = routes::instance_domains(cx).await?;
    let count = domains.len();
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
            "Its DNS records don't point here yet."
        } else {
            "Its certificate isn't working, so browsers and tools will refuse to connect."
        };
        findings.extend(failing(items, "domains", advice, &href));
    }
    Ok((count, findings))
}

async fn policies(cx: &Cx) -> Checked {
    let policies = collect(|page_token| async move {
        cx.svc
            .list_network_policies(
                cx.auth(),
                pb::ListTopologyResourcesRequest {
                    owner_scope_key: INSTANCE.into(),
                    page_size: PAGE_SIZE,
                    page_token,
                    include_granted: false,
                },
            )
            .await
            .map(|page| (page.network_policies, page.next_page_token))
    })
    .await?;
    Ok((policies.len(), Vec::new()))
}

async fn endpoints(cx: &Cx) -> Checked {
    let endpoints = routes::instance_endpoints(cx).await?;
    let count = endpoints.len();
    let hosts = routes::hostnames(&routes::instance_domains(cx).await?);
    let items = endpoints
        .into_iter()
        .map(|endpoint| {
            let name = routes::endpoint_address(&endpoint, &hosts);
            let observed = endpoint.observed.unwrap_or_default();
            (name, observed.state, observed.error)
        })
        .collect();
    let advice = "The Hub couldn't reach this address when it last checked.";
    let findings = failing(items, "endpoints", advice, &cx.page_href("endpoints"));
    Ok((count, findings))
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
    let count = gateways.len();
    let items = gateways
        .into_iter()
        .filter(|gateway| gateway.enabled)
        .map(|gateway| {
            (
                "A gateway".to_string(),
                gateway.reconciliation_state,
                gateway.reconciliation_error,
            )
        })
        .collect();
    let advice = "Its latest configuration isn't in effect.";
    let findings = failing(items, "gateways", advice, &cx.page_href("gateways"));
    Ok((count, findings))
}

async fn container_routes(cx: &Cx) -> Checked {
    let routes = routes::all(cx).await?;
    let findings = routes
        .iter()
        .filter(|route| routes::is_enabled(route) && !route.ready)
        .map(|route| Finding {
            tone: Tone::Warn,
            title: format!("{} isn't ready for containers", routes::host(route)),
            about: "Its endpoint hasn't passed its latest check, so image pulls may fail.".into(),
            action: (
                "Open container routes".into(),
                cx.page_href("container-routes"),
            ),
        })
        .collect();
    Ok((routes.len(), findings))
}

/// Reports failed background work, without counting past the first page.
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
        return Ok((0, Vec::new()));
    }
    let amount = match (count, response.next_page_token.is_empty()) {
        (1, true) => "One background task failed".to_string(),
        (count, true) => format!("{count} background tasks failed"),
        (count, false) => format!("More than {count} background tasks failed"),
    };
    let href = format!("{}?state=failed", cx.page_href("operations"));
    Ok((
        count,
        vec![Finding {
            tone: Tone::Bad,
            title: amount,
            about: "See what went wrong, and try again once it's fixed.".into(),
            action: ("See failed work".into(), href),
        }],
    ))
}

async fn registries(cx: &Cx) -> Checked {
    let registries = routes::all_registries(cx).await?;
    let findings = registries
        .iter()
        .filter(|registry| registry.index_state == "failed")
        .map(|registry| Finding {
            tone: Tone::Bad,
            title: format!("{} couldn't read its latest publication", registry.slug),
            about: "Visitors still see the last version that worked.".into(),
            action: (
                "Open registry".into(),
                format!("/{}/-/settings", registry.slug),
            ),
        })
        .collect();
    Ok((registries.len(), findings))
}

async fn administrators(cx: &Cx) -> Checked {
    let owners = access::human_owners(&access::members_at(cx, INSTANCE).await?);
    let findings = if owners == 1 {
        vec![Finding {
            tone: Tone::Warn,
            title: "Only one person can administer this Hub".into(),
            about: "If they lose access to their account, nobody can manage it.".into(),
            action: (
                "Add a second owner".into(),
                cx.action_href_with("access-grant", &[("role", "owner")]),
            ),
        }]
    } else {
        Vec::new()
    };
    Ok((owners, findings))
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
