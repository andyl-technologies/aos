//! Domains: hostnames that downloads are served from.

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

/// Lists domains, or shows one when the query names it.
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
                    @if observed.verified_at > 0 { "Verified " (ui::time(observed.verified_at)) } @else { "Not verified yet" }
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
        &["Hostname", "DNS", "Certificate", "Last check"],
        &rows,
        ui::empty(
            "No domains yet",
            "Add a hostname you control, like packages.example.com, to serve downloads from your own address.",
            add.clone(),
        ),
    );
    Ok(Page::new(
        "Domains",
        html! { (ui::filterable("domains", rows.len(), table)) (pager) },
    )
    .lead("Hostnames you control that downloads can be served from.")
    .action_if(
        !rows.is_empty(),
        html! { @if let Some(add) = add { (add) } },
    ))
}

/// Names a DNS or certificate state from the operator's point of view.
fn part_status(state: &str) -> Html {
    match state {
        "verified" | "active" => ui::badge(Tone::Good, "Working"),
        "pending" => ui::badge(Tone::Busy, "Not checked yet"),
        "failed" => ui::badge(Tone::Bad, "Needs attention"),
        "unconfigured" | "" => ui::badge(Tone::Quiet, "Not set up"),
        other => ui::status(other),
    }
}

fn is_working(state: &str) -> bool {
    matches!(state, "verified" | "active")
}

/// Finds the endpoints that answer on a domain.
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

/// Says why a check could not succeed yet, if that is already certain.
///
/// The check asks the domain's own HTTPS endpoint to prove its identity, so
/// it needs exactly one on the standard port.
fn check_obstacle(estate: &Estate, domain: &pb::Domain) -> Option<&'static str> {
    let answering = endpoints_on(estate, &domain.stable_id)
        .into_iter()
        .filter(|endpoint| endpoint.scheme == "https" && endpoint.effective_port == 443)
        .count();
    match answering {
        0 => Some(
            "The check connects to the domain over HTTPS, so it needs an HTTPS endpoint on the standard port first.",
        ),
        1 => None,
        _ => Some(
            "More than one HTTPS endpoint uses this domain on the standard port, so the check can't tell which one should answer. Keep only one.",
        ),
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

    // Someone else's checks aren't readable, nor useful to anyone but the owner.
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
                "Checked from",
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
            (ui::note(Tone::Bad, "The last check found a problem", html! {
                p { (observed.error) }
                @if !is_working(&observed.dns_state) {
                    p { "DNS changes can take up to a day to reach everyone. If the record below is in place, wait a little and check again." }
                }
            }))
        }
        @if checking {
            (ui::note(Tone::Busy, "Checking", html! { p { "The Hub is looking up the DNS record and connecting over HTTPS." } }))
        } @else if last_check == Some("failed") && observed.error.is_empty() && !verified {
            (ui::note(Tone::Bad, "The last check didn't finish", html! {
                p { "The Hub couldn't get an answer from this hostname over HTTPS. Make sure that the DNS record is in place, that the certificate is valid, and that the endpoint signs its answers with the key you registered." }
            }))
        }
        @if manageable && !verified { (tasks(cx, domain, endpoints.is_empty(), obstacle)) }
        (ui::section_with(
            "DNS",
            "DNS is the internet's address book. A record at your DNS provider points this hostname at your endpoint.",
            action(if desired.dns_configuration.is_some() { "Change" } else { "Set up" }, "domain-dns"),
            html! { (dns_facts(&domain.hostname, desired.dns_configuration.as_ref())) p { (part_status(&observed.dns_state)) } },
        ))
        (ui::section_with(
            "Certificate",
            "A certificate lets browsers and tools confirm that they reached your site and not an impostor.",
            action(if desired.certificate_configuration.is_some() { "Change" } else { "Set up" }, "domain-certificate"),
            html! { (certificate_facts(desired.certificate_configuration.as_ref())) p { (part_status(&observed.certificate_state)) } },
        ))
        (ui::section(
            "Endpoints",
            "The addresses that answer on this hostname.",
            ui::table("Endpoints", &["Address", "Status"], &endpoint_rows, html! { p.dim { "Nothing answers on this hostname yet." } }),
        ))
        (technical)
    };
    let page =
        Page::new(domain.hostname.clone(), ui::live("domain", checking, body)).lead(if verified {
            "DNS and the certificate both work."
        } else {
            "This domain isn't ready to serve downloads yet."
        });
    Ok(page.action_if(
        manageable,
        html! {
            @if obstacle.is_none() {
                (ui::button("Check now", &cx.action_href_with("domain-check", &[("id", id)]))) " "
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
        "Finish setting up",
        "",
        viz::checklist(&[
            Task {
                title: "Point the hostname".to_string(),
                about:
                    "Say where the hostname should lead, then add the record at your DNS provider."
                        .to_string(),
                done: desired.dns_configuration.is_some(),
                action: step("Set up DNS", "domain-dns"),
            },
            Task {
                title: "Choose a certificate".to_string(),
                about: "Needed for HTTPS.".to_string(),
                done: desired.certificate_configuration.is_some(),
                action: step("Set up certificate", "domain-certificate"),
            },
            Task {
                title: "Add an endpoint".to_string(),
                about: obstacle
                    .unwrap_or("An endpoint is the address that answers on this hostname.")
                    .to_string(),
                done: !no_endpoint && obstacle.is_none(),
                action: endpoint,
            },
            Task {
                title: "Check that it works".to_string(),
                about: "The Hub looks up the record and connects over HTTPS.".to_string(),
                done: false,
                action: obstacle
                    .is_none()
                    .then(|| step("Check now", "domain-check"))
                    .flatten(),
            },
        ]),
    )
}

/// Chooses the record type that can hold a target.
fn record_type(target: &str) -> &'static str {
    match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "A",
        Ok(IpAddr::V6(_)) => "AAAA",
        Err(_) => "CNAME",
    }
}

/// Shows the record to create, ready to copy.
fn dns_facts(hostname: &str, configuration: Option<&pb::DnsConfiguration>) -> Html {
    use pb::dns_configuration::Configuration;

    match configuration.and_then(|configuration| configuration.configuration.as_ref()) {
        None => html! { p.dim { "The Hub doesn't know yet where this hostname should lead." } },
        Some(Configuration::External(external)) => html! {
            p { "Create this record at your DNS provider:" }
            (ui::facts(&[
                ("Type", html! { code { (record_type(&external.expected_target)) } }),
                ("Name", ui::copyable(hostname)),
                ("Value", ui::copyable(&external.expected_target)),
            ]))
        },
        Some(Configuration::HubManaged(managed)) => ui::facts(&[
            ("Kept up to date by", html! { (managed.provider) }),
            ("Zone", html! { code { (managed.zone_id) } }),
            ("Leads to", html! { code { (managed.target) } }),
            (
                "Remembered for",
                html! { (ui::duration(i64::from(managed.ttl_seconds))) },
            ),
        ]),
    }
}

fn certificate_facts(configuration: Option<&pb::CertificateConfiguration>) -> Html {
    use pb::certificate_configuration::Configuration;

    match configuration.and_then(|configuration| configuration.configuration.as_ref()) {
        None => html! { p.dim { "No certificate is set up." } },
        Some(Configuration::HubManaged(managed)) => ui::facts(&[
            ("Renewed automatically", html! { "Yes" }),
            ("Issued by", html! { (managed.issuer) }),
            (
                "Proves ownership through",
                html! { (managed.dns_challenge_provider) },
            ),
        ]),
        Some(Configuration::External(external)) => ui::facts(&[
            (
                "Renewed automatically",
                html! { "No. You replace it before it expires" },
            ),
            (
                "Kept at",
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
