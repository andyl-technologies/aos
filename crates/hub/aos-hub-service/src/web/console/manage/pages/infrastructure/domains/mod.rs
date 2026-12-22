//! Domains: list and detail views.

pub(super) mod configure;

use std::net::IpAddr;

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::common::{operation_state, page_of, recent_checks, shared_note, technical};
use super::delete::Delete;
use super::estate::{Estate, Kind, detail_href};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz::{self, Task};

/// Lists domains, or renders one domain when `id` is set.
///
/// # Errors
///
/// Returns not-found for an unknown domain, or a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("id") {
        return detail(cx, &id).await;
    }

    let estate = Estate::load(cx, &[Kind::Domain, Kind::Endpoint]).await?;
    let (shown, pager) = page_of(cx, &estate.domains);
    let rows: Vec<Vec<Html>> = shown
        .iter()
        .map(|domain| {
            let observed = domain.observed.clone().unwrap_or_default();
            vec![
                html! { a href=(detail_href(cx, Kind::Domain, &domain.stable_id)) { (domain.hostname) } },
                part_status(&observed.dns_state),
                part_status(&observed.certificate_state),
                html! {
                    @if observed.verified_at > 0 { (ui::time(observed.verified_at)) } @else { span.dim { "Never" } }
                    @if !observed.error.is_empty() { small { (observed.error) } }
                },
            ]
        })
        .collect();
    let add = cx
        .allows("domain.manage")
        .then(|| ui::button("Add domain", &cx.action_href("domain-add")));
    let table = ui::table(
        "Domains",
        &["Hostname", "DNS", "Certificate", "Verified"],
        &rows,
        ui::empty("No domains", add.clone()),
    );
    Ok(Page::new(
        "Domains",
        html! { (ui::filterable("domains", rows.len(), table)) (pager) },
    )
    .action_if(
        !rows.is_empty(),
        html! { @if let Some(add) = add { (add) } },
    ))
}

fn part_status(state: &str) -> Html {
    match state {
        "verified" | "active" => ui::badge(Tone::Good, "Verified"),
        "pending" => ui::badge(Tone::Busy, "Pending"),
        "failed" => ui::badge(Tone::Bad, "Failed"),
        "unconfigured" | "" => ui::badge(Tone::Quiet, "Unset"),
        other => ui::status(other),
    }
}

fn is_working(state: &str) -> bool {
    matches!(state, "verified" | "active")
}

fn endpoints_on<'a>(estate: &'a Estate, domain: &str) -> Vec<&'a pb::Endpoint> {
    estate
        .endpoints
        .iter()
        .filter(|endpoint| {
            let host = endpoint.host.as_ref().and_then(|host| host.host.as_ref());
            matches!(host, Some(pb::endpoint_host::Host::DomainId(id)) if id == domain)
        })
        .collect()
}

/// Checks whether the domain has the single HTTPS:443 endpoint required for verification.
fn check_obstacle(estate: &Estate, domain: &pb::Domain) -> Option<&'static str> {
    let answering = endpoints_on(estate, &domain.stable_id)
        .into_iter()
        .filter(|endpoint| endpoint.scheme == "https" && endpoint.effective_port == 443)
        .count();
    match answering {
        0 => Some("Requires an HTTPS endpoint on port 443 before verification."),
        1 => None,
        _ => Some("More than one HTTPS:443 endpoint uses this domain. Keep only one."),
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, &[Kind::Domain, Kind::Endpoint]).await?;
    let domain = estate.domain(id).ok_or(PageError::NotFound)?;
    let owned = estate.owns(&domain.owner_scope_key);
    let manageable = owned && cx.allows("domain.manage");
    let observed = domain.observed.clone().unwrap_or_default();
    let desired = domain.desired.clone().unwrap_or_default();
    let obstacle = check_obstacle(&estate, domain);
    let verified = is_working(&observed.dns_state) && is_working(&observed.certificate_state);

    let checks = if owned {
        recent_checks(
            cx,
            pb::operation_resource_ref::Target::DomainId(id.to_string()),
        )
        .await?
    } else {
        Vec::new()
    };
    let last_check = checks.first().map(operation_state);
    let checking = matches!(last_check, Some("pending" | "running"));

    let endpoints = endpoints_on(&estate, id);
    let endpoint_rows: Vec<Vec<Html>> = endpoints
        .iter()
        .map(|endpoint| {
            vec![
                html! { a href=(detail_href(cx, Kind::Endpoint, &endpoint.stable_id)) { (estate.endpoint_address(endpoint)) } },
                super::endpoints::health(endpoint),
            ]
        })
        .collect();
    let technical = technical(
        cx,
        &estate,
        id,
        &domain.owner_scope_key,
        &domain.resource_version,
        (domain.created_at, domain.updated_at),
        vec![
            ("Evidence digest", ui::hash(&observed.observation_digest)),
            (
                "Probe location",
                super::common::or_unset(&observed.probe_location),
            ),
        ],
    )
    .await?;

    let action = |label: &str, key: &str| {
        html! { @if manageable { (ui::button_secondary(label, &cx.action_href_with(key, &[("id", id)]))) } }
    };
    let body = html! {
        (shared_note(&estate, &domain.owner_scope_key, Kind::Domain))
        @if !observed.error.is_empty() {
            (ui::note(Tone::Bad, "Verification failed", html! {
                p { (observed.error) }
            }))
        }
        @if checking {
            (ui::note(Tone::Busy, "Checking", html! { p { "Verifying DNS and HTTPS probe." } }))
        } @else if last_check == Some("failed") && observed.error.is_empty() && !verified {
            (ui::note(Tone::Bad, "Check failed", html! {
                p { "HTTPS probe did not respond. Verify DNS record, TLS certificate, and endpoint signing key." }
            }))
        }
        @if manageable && !verified { (tasks(cx, domain, endpoints.is_empty(), obstacle)) }
        (ui::section_with(
            "DNS",
            action(if desired.dns_configuration.is_some() { "Edit" } else { "Configure" }, "domain-dns"),
            html! { (dns_facts(&domain.hostname, desired.dns_configuration.as_ref())) p { (part_status(&observed.dns_state)) } },
        ))
        (ui::section_with(
            "Certificate",
            action(if desired.certificate_configuration.is_some() { "Edit" } else { "Configure" }, "domain-certificate"),
            html! { (certificate_facts(desired.certificate_configuration.as_ref())) p { (part_status(&observed.certificate_state)) } },
        ))
        (ui::section(
            "Endpoints",
            ui::table("Endpoints", &["Endpoint", "Status"], &endpoint_rows, html! { p.dim { "No endpoints." } }),
        ))
        (technical)
    };
    let page = Page::new(domain.hostname.clone(), ui::live("domain", checking, body));
    Ok(page.action_if(
        manageable,
        html! {
            @if obstacle.is_none() {
                (ui::button("Verify", &cx.action_href_with("domain-check", &[("id", id)]))) " "
            }
            (ui::button_danger("Delete", &cx.action_href_with(Delete::key(Kind::Domain), &[("id", id)])))
        },
    ))
}

fn tasks(cx: &Cx, domain: &pb::Domain, no_endpoint: bool, obstacle: Option<&'static str>) -> Html {
    let id = domain.stable_id.as_str();
    let desired = domain.desired.clone().unwrap_or_default();
    let step =
        |label: &str, key: &str| Some((label.to_string(), cx.action_href_with(key, &[("id", id)])));
    let endpoint = cx.allows("endpoint.manage").then(|| {
        (
            "Add endpoint".to_string(),
            cx.action_href_with("endpoint-create", &[("domain", id)]),
        )
    });
    ui::section(
        "Setup",
        viz::checklist(&[
            Task {
                title: "Configure DNS".to_string(),
                about: "Record expected target and add DNS record.".to_string(),
                done: desired.dns_configuration.is_some(),
                action: step("Configure DNS", "domain-dns"),
            },
            Task {
                title: "Configure certificate".to_string(),
                about: "Set external reference or managed issuer.".to_string(),
                done: desired.certificate_configuration.is_some(),
                action: step("Configure cert", "domain-certificate"),
            },
            Task {
                title: "Add HTTPS endpoint".to_string(),
                about: obstacle
                    .unwrap_or("Port 443 endpoint on this domain.")
                    .to_string(),
                done: !no_endpoint && obstacle.is_none(),
                action: endpoint,
            },
            Task {
                title: "Verify domain".to_string(),
                about: "Run DNS and HTTPS probe check.".to_string(),
                done: false,
                action: obstacle
                    .is_none()
                    .then(|| step("Verify", "domain-check"))
                    .flatten(),
            },
        ]),
    )
}

fn record_type(target: &str) -> &'static str {
    match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "A",
        Ok(IpAddr::V6(_)) => "AAAA",
        Err(_) => "CNAME",
    }
}

fn dns_facts(hostname: &str, configuration: Option<&pb::DnsConfiguration>) -> Html {
    use pb::dns_configuration::Configuration;

    match configuration.and_then(|configuration| configuration.configuration.as_ref()) {
        None => html! { p.dim { "Unconfigured." } },
        Some(Configuration::External(external)) => ui::facts(&[
            (
                "Type",
                html! { code { (record_type(&external.expected_target)) } },
            ),
            ("Name", ui::copyable(hostname)),
            ("Value", ui::copyable(&external.expected_target)),
        ]),
        Some(Configuration::HubManaged(managed)) => ui::facts(&[
            ("Provider", html! { (managed.provider) }),
            ("Zone", html! { code { (managed.zone_id) } }),
            ("Target", html! { code { (managed.target) } }),
            (
                "TTL",
                html! { (ui::duration(i64::from(managed.ttl_seconds))) },
            ),
        ]),
    }
}

fn certificate_facts(configuration: Option<&pb::CertificateConfiguration>) -> Html {
    use pb::certificate_configuration::Configuration;

    match configuration.and_then(|configuration| configuration.configuration.as_ref()) {
        None => html! { p.dim { "Unconfigured." } },
        Some(Configuration::HubManaged(managed)) => ui::facts(&[
            ("Source", html! { "Managed" }),
            ("Issuer", html! { (managed.issuer) }),
            ("DNS challenge", html! { (managed.dns_challenge_provider) }),
        ]),
        Some(Configuration::External(external)) => ui::facts(&[
            ("Source", html! { "External" }),
            (
                "Secret ref",
                html! { code { (external.certificate_secret_ref) } },
            ),
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_match_what_the_target_is() {
        assert_eq!(record_type("203.0.113.10"), "A");
        assert_eq!(record_type("2001:db8::1"), "AAAA");
        assert_eq!(record_type("cdn.example.net"), "CNAME");
    }

    #[test]
    fn a_check_needs_exactly_one_standard_https_endpoint() {
        let domain = pb::Domain {
            stable_id: "domain-1".into(),
            ..Default::default()
        };
        let endpoint = |scheme: &str, effective_port| pb::Endpoint {
            scheme: scheme.into(),
            effective_port,
            host: Some(pb::EndpointHost {
                host: Some(pb::endpoint_host::Host::DomainId("domain-1".into())),
            }),
            ..Default::default()
        };
        let estate = |endpoints| Estate {
            endpoints,
            ..Estate::default()
        };
        let alone = estate(vec![endpoint("https", 443), endpoint("http", 80)]);
        assert_eq!(check_obstacle(&alone, &domain), None);
        let custom_port = estate(vec![endpoint("https", 8443)]);
        assert!(check_obstacle(&custom_port, &domain).is_some());
        let twice = estate(vec![endpoint("https", 443), endpoint("https", 443)]);
        assert!(
            check_obstacle(&twice, &domain)
                .unwrap()
                .contains("More than one")
        );
    }
}
