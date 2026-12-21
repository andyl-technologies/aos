//! Adds an endpoint step by step.

use std::net::IpAddr;

use aos_hub_api as pb;

use super::super::boundaries::kind_label;
use super::super::common::{check_id, id_field, plain_warnings};
use super::super::estate::{Estate, Kind, detail_href, new_id, origin, policy_name};
use super::{can_serve_storage, ingress_label, probe};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Adds an endpoint and its first version.
pub(in super::super) struct AddEndpoint;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddEndpoint {
    fn meta(&self) -> Meta {
        Meta {
            key: "endpoint-create",
            permission: "endpoint.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let estate = Estate::load(cx, &[Kind::Domain, Kind::Policy, Kind::Endpoint]).await?;
        let domains: Vec<Choice> = estate
            .domains
            .iter()
            .filter(|domain| estate.owns(&domain.owner_scope_key))
            .map(|domain| Choice::new(&domain.stable_id, &domain.hostname))
            .collect();
        let has_domains = !domains.is_empty();
        let policies: Vec<Choice> = estate
            .policies
            .iter()
            .filter(|policy| policy.default_revision > 0)
            .map(|policy| {
                Choice::new(&policy.stable_id, policy_name(policy)).about(kind_label(&policy.kind))
            })
            .collect();
        let public = estate
            .policies
            .iter()
            .find(|policy| policy.kind == "public" && policy.default_revision > 0)
            .map(|policy| policy.stable_id.clone())
            .unwrap_or_default();

        let mut address = Step::new("Address").field(
            Field::cards(
                "host",
                "What do clients connect to?",
                vec![
                    Choice::new("domain", "A hostname")
                        .about("Recommended. People can read it, and you can move servers without changing it."),
                    Choice::new("ip", "An IP address")
                        .about("For private networks without DNS."),
                ],
            )
            .value(if has_domains { "domain" } else { "" })
            .required(),
        );
        if has_domains {
            address = address.field(
                Field::select("domain", "Domain", domains)
                    .required()
                    .when("host", &["domain"]),
            );
        } else {
            // Without this, choosing a hostname would lead nowhere.
            address = address.aside(ui::note(
                ui::Tone::Warn,
                "You don't have a domain yet",
                maud::html! { p { "To use a hostname, " a href=(cx.action_href("domain-add")) { "add a domain" } " first. You can continue here with an IP address." } },
            ));
        }
        let address = address
            .field(
                Field::text("ip", "IP address")
                    .hint("The address of the server or load balancer that answers.")
                    .placeholder("10.0.12.4")
                    .required()
                    .when("host", &["ip"]),
            )
            .field(
                Field::cards(
                    "scheme",
                    "Is the connection encrypted?",
                    vec![
                        Choice::new("https", "Yes, HTTPS").about("Recommended for everything."),
                        Choice::new("http", "No, HTTP").about(
                            "Only for public files, or inside a network that already encrypts traffic.",
                        ),
                    ],
                )
                .value("https")
                .required(),
            );

        let mut serving = Step::new("Who and how");
        if public.is_empty() {
            // The built-in public policy belongs to the operators, and an
            // organization sees it only after they share it.
            serving = serving.aside(ui::note(
                ui::Tone::Quiet,
                "Want to serve everyone on the internet?",
                maud::html! { p { "The people who run this Hub first have to share the network policy Public internet with your organization. Ask them if it isn't listed." } },
            ));
        }

        Ok(Form::new("Add an endpoint", cx.page_href("endpoints"))
            .intro("An endpoint is an address clients connect to. You can't change the address later, but you can change how it's served.")
            .step(address)
            .step(
                serving
                    .field(
                        Field::select("policy", "Who can connect?", policies)
                            .hint("Only network policies that are in effect are listed.")
                            .value(public)
                            .required(),
                    )
                    .field(ingress_field(pb::EndpointIngressKind::Hub as i32)),
            )
            .step(probe::step(None))
            .step(
                advanced_fields(None)
                    .into_iter()
                    .fold(
                        Step::new("Advanced")
                            .about("The Hub fills these in for you. Change them only if your setup needs it."),
                        Step::field,
                    )
                    .field(
                        Field::text("port", "Port")
                            .hint("Leave blank for the standard one: 443 for HTTPS, 80 for HTTP.")
                            .rule(Rule::Range(1, 65_535)),
                    )
                    .field(id_field(Kind::Endpoint)),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        check_id(values, &mut errors);
        if let Err(ActionError::Field(field, problem)) = probe::configuration(values) {
            errors.insert(field.to_string(), problem);
        }

        let estate = Estate::load(cx, &[Kind::Domain, Kind::Policy, Kind::Endpoint]).await?;
        if let Some(problem) = tls_problem(values, values.get("scheme")) {
            errors.insert("tls_provider".to_string(), problem.to_string());
        }
        match host(&estate, values) {
            Err(ActionError::Field(field, problem)) => {
                errors.insert(field.to_string(), problem);
            }
            Err(ActionError::Page(error)) => return Err(error),
            Ok(wanted) => {
                let port = port(values);
                let existing = estate.endpoints.iter().find(|endpoint| {
                    endpoint.host.as_ref() == Some(&wanted)
                        && endpoint.scheme == values.get("scheme")
                        && endpoint.effective_port == port
                });
                if existing.is_some() {
                    errors.insert(
                        host_field(values).to_string(),
                        "You already have an endpoint at this address.".to_string(),
                    );
                }
            }
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let estate = Estate::load(cx, &[Kind::Domain, Kind::Policy, Kind::Endpoint]).await?;
        let host = host(&estate, values)?;
        let policy = estate
            .policy(values.get("policy"))
            .filter(|policy| policy.default_revision > 0)
            .ok_or_else(|| {
                ActionError::field("policy", "Choose a network policy that is in effect.")
            })?;
        let scheme = values.get("scheme").to_string();
        let effective_port = port(values);
        let name = host_name(&estate, &host);
        let stable_id = new_id(Kind::Endpoint, &name, values.optional("permanent_id"), key);
        let domain = estate.domain(values.get("domain"));
        let revision = revision(
            values,
            &scheme,
            policy.default_revision,
            domain.filter(|_| values.get("host") == "domain"),
            &stable_id,
        )?;
        let address = origin(&scheme, &name, effective_port);
        let response = cx
            .svc
            .plan_create_endpoint(
                cx.auth(),
                pb::PlanEndpointMutationRequest {
                    stable_id,
                    owner_scope_key: estate.scope.clone(),
                    scheme,
                    host: Some(host),
                    effective_port,
                    network_policy_id: policy.stable_id.clone(),
                    revision: Some(revision.clone()),
                    idempotency_key: key.to_string(),
                    ..Default::default()
                },
            )
            .await?;

        let mut review = Review::planned(response, format!("add the endpoint {address}."))?
            .change(Change::add("Address", &address))
            .change(Change::add("Who can connect", policy_name(policy)))
            .change(Change::add(
                "Answered by",
                ingress_label(revision.ingress_kind),
            ))
            .changes([revision
                .tls
                .as_ref()
                .map(|tls| Change::add("Certificate", describe_tls(tls)))])
            .consequence("The address, port, and network policy can't be changed later.")
            .consequence("The Hub doesn't set up servers or DNS. Whatever answers at this address has to be running already, or be set up by you.")
            .confirm("Add endpoint");
        plain_warnings(&mut review.warnings);
        Ok(if can_serve_storage(revision.ingress_kind) {
            review.consequence("Next, add a gateway to connect this address to storage.")
        } else {
            review.consequence(
                "Next, choose this endpoint in the delivery settings of a registry or cache.",
            )
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let endpoint = cx
            .svc
            .apply_create_endpoint(cx.auth(), confirm!(confirmed, ApplyEndpointMutationRequest))
            .await?
            .endpoint
            .unwrap_or_default();
        Ok(Receipt::done(
            "Endpoint added",
            detail_href(cx, Kind::Endpoint, &endpoint.stable_id),
        ))
    }
}

/// Asks what answers at the address.
pub(super) fn ingress_field(current: i32) -> Field {
    let value = match pb::EndpointIngressKind::try_from(current) {
        Ok(pb::EndpointIngressKind::External) => "external",
        Ok(pb::EndpointIngressKind::Layer7) => "layer7",
        _ => "hub",
    };
    Field::cards(
        "ingress",
        "What answers at this address?",
        vec![
            Choice::new("hub", "This Hub").about(
                "Recommended to start. The Hub serves the files and can check who is asking.",
            ),
            Choice::new("external", "A CDN or storage service").about(
                "Clients download without going through the Hub. Fastest for public files. Needs a gateway.",
            ),
            Choice::new("layer7", "A proxy that routes by path").about(
                "Your own proxy sends some paths to the Hub and others straight to storage.",
            ),
        ],
    )
    .value(value)
    .required()
}

/// Asks for the settings that normally follow from other answers.
///
/// Fields start from `current` when changing an existing endpoint.
pub(super) fn advanced_fields(current: Option<&pb::EndpointRevisionSpec>) -> Vec<Field> {
    let tls = current
        .and_then(|spec| spec.tls.clone())
        .unwrap_or_default();
    vec![
        Field::text("listener", "Listener")
            .hint("What answers at the address, by the name your team uses. Leave blank to use the domain.")
            .help("This is a label for the listener in your load balancer, CDN, or server. The Hub records it so that others can find the right one.")
            .value(current.map_or("", |spec| spec.listener_configuration_ref.as_str()))
            .rule(Rule::MaxLength(512)),
        Field::text("tls_provider", "Who provides the certificate?")
            .hint("A short lowercase name. Leave blank to follow the domain's certificate settings. Used only with HTTPS.")
            .value(tls.provider),
        Field::text("tls_ref", "Where is the certificate kept?")
            .hint("A name or location your team recognizes. Leave blank to follow the domain. Used only with HTTPS.")
            .value(tls.certificate_ref)
            .rule(Rule::MaxLength(512)),
        Field::switch("client_certificate", "Clients must present a certificate too")
            .hint("Also called mutual TLS. Most package tools need extra setup for this. Used only with HTTPS.")
            .on(tls.require_client_certificate),
    ]
}

/// Explains an unusable certificate provider name.
pub(super) fn tls_problem(values: &Values, scheme: &str) -> Option<&'static str> {
    let provider = values.get("tls_provider");
    let valid = provider.len() <= 64
        && provider.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        });
    (scheme == "https" && !valid)
        .then_some("Use lowercase letters, numbers, hyphens, or underscores.")
}

/// Builds the versioned part of an endpoint from the answers.
///
/// `fallback` labels the listener and certificate when there is no domain to
/// take them from.
///
/// # Errors
///
/// Returns the field to correct.
pub(super) fn revision(
    values: &Values,
    scheme: &str,
    boundary_revision: i64,
    domain: Option<&pb::Domain>,
    fallback: &str,
) -> Result<pb::EndpointRevisionSpec, ActionError> {
    use pb::certificate_configuration::Configuration;

    let fallback = domain.map_or(fallback, |domain| domain.stable_id.as_str());
    let (provider, reference) = match domain
        .and_then(|domain| domain.desired.as_ref())
        .and_then(|desired| desired.certificate_configuration.as_ref())
        .and_then(|configuration| configuration.configuration.as_ref())
    {
        Some(Configuration::HubManaged(managed)) => (managed.issuer.as_str(), fallback),
        Some(Configuration::External(external)) => {
            ("external", external.certificate_secret_ref.as_str())
        }
        None => ("external", fallback),
    };
    let or =
        |name: &str, default: &str| values.optional(name).unwrap_or_else(|| default.to_string());
    let ingress = match values.get("ingress") {
        "external" => pb::EndpointIngressKind::External,
        "layer7" => pb::EndpointIngressKind::Layer7,
        _ => pb::EndpointIngressKind::Hub,
    };
    Ok(pb::EndpointRevisionSpec {
        boundary_revision,
        ingress_kind: ingress as i32,
        listener_configuration_ref: or("listener", fallback),
        tls: (scheme == "https").then(|| pb::TlsConfiguration {
            provider: or("tls_provider", provider),
            certificate_ref: or("tls_ref", reference),
            require_client_certificate: values.flag("client_certificate"),
        }),
        probe_configuration_ref: probe::configuration(values)?,
    })
}

/// Describes certificate settings in one line.
pub(super) fn describe_tls(tls: &pb::TlsConfiguration) -> String {
    let client = if tls.require_client_certificate {
        ", and clients need one too"
    } else {
        ""
    };
    if tls.provider == "external" {
        format!("Managed by you, kept at {}{client}", tls.certificate_ref)
    } else {
        format!("{} from {}{client}", tls.certificate_ref, tls.provider)
    }
}

fn port(values: &Values) -> u32 {
    let standard = if values.get("scheme") == "http" {
        80
    } else {
        443
    };
    values
        .integer("port")
        .and_then(|port| u32::try_from(port).ok())
        .unwrap_or(standard)
}

fn host_field(values: &Values) -> &'static str {
    match values.get("host") {
        "domain" => "domain",
        "ip" => "ip",
        _ => "host",
    }
}

fn host(estate: &Estate, values: &Values) -> Result<pb::EndpointHost, ActionError> {
    use pb::endpoint_host::Host;

    let host = match values.get("host") {
        "domain" => {
            let domain = estate.domain(values.get("domain")).ok_or_else(|| {
                let field = if estate.domains.is_empty() {
                    "host"
                } else {
                    "domain"
                };
                ActionError::field(field, "Add or choose a domain first.")
            })?;
            Host::DomainId(domain.stable_id.clone())
        }
        "ip" => {
            let typed = values.get("ip").trim_matches(['[', ']']);
            let address: IpAddr = typed.parse().map_err(|_| {
                ActionError::field(
                    "ip",
                    "Enter an IP address like 10.0.12.4 or 2001:db8::4, without a port.",
                )
            })?;
            let public = estate
                .policy(values.get("policy"))
                .is_none_or(|policy| policy.kind == "public");
            if public && !aos_hub_model::url_guard::is_global_ip(address) {
                return Err(ActionError::field(
                    "ip",
                    "This address only works inside a private network. Choose the network policy for that network in the next step, or enter a public address.",
                ));
            }
            match address {
                IpAddr::V4(address) => Host::Ipv4(address.octets().to_vec()),
                IpAddr::V6(address) => {
                    if let Some(plain) = address.to_ipv4_mapped() {
                        return Err(ActionError::field(
                            "ip",
                            format!("Enter this address in its IPv4 form, {plain}."),
                        ));
                    }
                    Host::Ipv6(address.octets().to_vec())
                }
            }
        }
        _ => return Err(ActionError::field("host", "Choose an option.")),
    };
    Ok(pb::EndpointHost { host: Some(host) })
}

fn host_name(estate: &Estate, host: &pb::EndpointHost) -> String {
    let address = estate.endpoint_address(&pb::Endpoint {
        host: Some(host.clone()),
        ..Default::default()
    });
    // Without a scheme, the shared formatter yields "://host:0".
    address
        .trim_start_matches("://")
        .trim_end_matches(":0")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "public_key=11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo&signer=external&signer_ref=k";

    fn values(body: &str) -> Values {
        Values::from_body(format!("{body}&{KEY}").as_bytes())
    }

    #[test]
    fn https_details_follow_the_domain_unless_overridden() {
        let domain = pb::Domain {
            stable_id: "domain-1".into(),
            desired: Some(pb::DomainDesiredState {
                certificate_configuration: Some(pb::CertificateConfiguration {
                    configuration: Some(pb::certificate_configuration::Configuration::HubManaged(
                        pb::HubManagedCertificateConfiguration {
                            issuer: "acme".into(),
                            ..Default::default()
                        },
                    )),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec = revision(&values("ingress=external"), "https", 2, Some(&domain), "x").unwrap();
        assert_eq!(spec.listener_configuration_ref, "domain-1");
        assert_eq!(
            describe_tls(spec.tls.as_ref().unwrap()),
            "domain-1 from acme"
        );

        let chosen = values("ingress=hub&tls_provider=cdn&tls_ref=cert-9&client_certificate=on");
        let spec = revision(&chosen, "https", 2, Some(&domain), "x").unwrap();
        assert_eq!(
            describe_tls(spec.tls.as_ref().unwrap()),
            "cert-9 from cdn, and clients need one too"
        );
        assert!(
            revision(&chosen, "http", 2, None, "x")
                .unwrap()
                .tls
                .is_none()
        );
    }

    #[test]
    fn private_addresses_need_a_private_network() {
        let estate = Estate {
            policies: vec![pb::NetworkPolicy {
                stable_id: "office".into(),
                kind: "vpn".into(),
                default_revision: 1,
                ..Default::default()
            }],
            ..Estate::default()
        };
        let open = values("host=ip&ip=10.0.0.4&policy=instance:public");
        assert!(matches!(
            host(&estate, &open),
            Err(ActionError::Field("ip", _))
        ));
        let private = host(&estate, &values("host=ip&ip=10.0.0.4&policy=office")).unwrap();
        assert_eq!(host_name(&estate, &private), "10.0.0.4");
        let six = host(&estate, &values("host=ip&ip=[fd00::4]&policy=office")).unwrap();
        assert_eq!(host_name(&estate, &six), "[fd00::4]");
        for mistake in ["ip=::ffff:10.0.0.4", "ip=10.0.0.4:80", "ip="] {
            let body = format!("host=ip&{mistake}&policy=office");
            assert!(host(&estate, &values(&body)).is_err(), "{mistake}");
        }
    }

    #[test]
    fn a_blank_port_means_the_standard_one() {
        assert_eq!(port(&values("scheme=https")), 443);
        assert_eq!(port(&values("scheme=http")), 80);
        assert_eq!(port(&values("scheme=http&port=8080")), 8080);
    }
}
