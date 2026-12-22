//! Creates an endpoint and its initial generation.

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

/// Creates an endpoint.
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

        let mut address = Step::new("Endpoint").field(
            Field::cards(
                "host",
                "Host type",
                vec![
                    Choice::new("domain", "Hostname"),
                    Choice::new("ip", "IP address").about("Private networks without DNS."),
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
            address = address.aside(ui::note(
                ui::Tone::Warn,
                "No domains",
                maud::html! { p { a href=(cx.action_href("domain-add")) { "Add domain" } " to use a hostname, or continue with an IP address." } },
            ));
        }
        let address = address
            .field(
                Field::text("ip", "IP address")
                    .placeholder("10.0.12.4")
                    .required()
                    .when("host", &["ip"]),
            )
            .field(
                Field::cards(
                    "scheme",
                    "Protocol",
                    vec![
                        Choice::new("https", "HTTPS"),
                        Choice::new("http", "HTTP")
                            .about("Unencrypted; use only inside an encrypted network policy."),
                    ],
                )
                .value("https")
                .required(),
            );

        let mut serving = Step::new("Access");
        if public.is_empty() {
            serving = serving.aside(ui::note(
                ui::Tone::Quiet,
                "Public internet policy not shared",
                maud::html! { p { "Ask an instance admin to share the Public internet network policy for public endpoints." } },
            ));
        }

        Ok(Form::new("Add endpoint", cx.page_href("endpoints"))
            .step(address)
            .step(
                serving
                    .field(
                        Field::select("policy", "Network policy", policies)
                            .hint("Active network policies only.")
                            .value(public)
                            .required(),
                    )
                    .field(ingress_field(pb::EndpointIngressKind::Hub as i32)),
            )
            .step(probe::step(None))
            .step(
                advanced_fields(None)
                    .into_iter()
                    .fold(Step::new("Advanced"), Step::field)
                    .field(
                        Field::text("port", "Port")
                            .hint("Blank = 443 (HTTPS) / 80 (HTTP).")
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
                        "Endpoint already exists at this host, protocol, and port.".to_string(),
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
            .ok_or_else(|| ActionError::field("policy", "Select an active network policy."))?;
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

        let mut review = Review::planned(response, format!("add endpoint {address}."))?
            .change(Change::add("Endpoint", &address))
            .change(Change::add("Network policy", policy_name(policy)))
            .change(Change::add("Ingress", ingress_label(revision.ingress_kind)))
            .changes([revision
                .tls
                .as_ref()
                .map(|tls| Change::add("Certificate", describe_tls(tls)))])
            .consequence("Host, port, and network policy are immutable after creation.")
            .consequence("Hub does not provision servers or DNS.")
            .confirm("Add endpoint");
        plain_warnings(&mut review.warnings);
        Ok(if can_serve_storage(revision.ingress_kind) {
            review.consequence("Add a gateway next to attach storage.")
        } else {
            review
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
            "Endpoint added.",
            detail_href(cx, Kind::Endpoint, &endpoint.stable_id),
        ))
    }
}

/// Ingress kind card selector.
pub(super) fn ingress_field(current: i32) -> Field {
    let value = match pb::EndpointIngressKind::try_from(current) {
        Ok(pb::EndpointIngressKind::External) => "external",
        Ok(pb::EndpointIngressKind::Layer7) => "layer7",
        _ => "hub",
    };
    Field::cards(
        "ingress",
        "Ingress",
        vec![
            Choice::new("hub", "Hub").about("Hub serves requests and enforces access policy."),
            Choice::new("external", "CDN / storage").about("Bypasses Hub; requires a gateway."),
            Choice::new("layer7", "Layer-7 proxy")
                .about("Routes paths between Hub and storage gateways."),
        ],
    )
    .value(value)
    .required()
}

/// Listener and TLS override fields.
pub(super) fn advanced_fields(current: Option<&pb::EndpointRevisionSpec>) -> Vec<Field> {
    let tls = current
        .and_then(|spec| spec.tls.clone())
        .unwrap_or_default();
    vec![
        Field::text("listener", "Listener ref")
            .hint("Blank defaults to domain ID.")
            .value(current.map_or("", |spec| spec.listener_configuration_ref.as_str()))
            .rule(Rule::MaxLength(512)),
        Field::text("tls_provider", "TLS provider")
            .hint("HTTPS only. Blank inherits domain certificate.")
            .value(tls.provider),
        Field::text("tls_ref", "Certificate ref")
            .hint("HTTPS only. Blank inherits domain certificate.")
            .value(tls.certificate_ref)
            .rule(Rule::MaxLength(512)),
        Field::switch("client_certificate", "Require client certs")
            .hint("HTTPS only; enforces mTLS.")
            .on(tls.require_client_certificate),
    ]
}

/// Validates TLS provider token characters for HTTPS endpoints.
pub(super) fn tls_problem(values: &Values, scheme: &str) -> Option<&'static str> {
    let provider = values.get("tls_provider");
    let valid = provider.len() <= 64
        && provider.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        });
    (scheme == "https" && !valid)
        .then_some("Use lowercase ASCII letters, digits, hyphens, or underscores.")
}

/// Builds an endpoint generation spec from submitted fields.
///
/// # Errors
///
/// Returns field errors for invalid probe signing inputs.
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

/// Formats TLS configuration concisely.
pub(super) fn describe_tls(tls: &pb::TlsConfiguration) -> String {
    let client = if tls.require_client_certificate {
        " (mTLS)"
    } else {
        ""
    };
    if tls.provider == "external" {
        format!("External: {}{client}", tls.certificate_ref)
    } else {
        format!("{} ({}){client}", tls.certificate_ref, tls.provider)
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
                ActionError::field(field, "Select or add a domain first.")
            })?;
            Host::DomainId(domain.stable_id.clone())
        }
        "ip" => {
            let typed = values.get("ip").trim_matches(['[', ']']);
            let address: IpAddr = typed.parse().map_err(|_| {
                ActionError::field("ip", "Invalid IP address (omit port, e.g. 10.0.12.4).")
            })?;
            let public = estate
                .policy(values.get("policy"))
                .is_none_or(|policy| policy.kind == "public");
            if public && !aos_hub_model::url_guard::is_global_ip(address) {
                return Err(ActionError::field(
                    "ip",
                    "Private IP requires a non-public network policy.",
                ));
            }
            match address {
                IpAddr::V4(address) => Host::Ipv4(address.octets().to_vec()),
                IpAddr::V6(address) => {
                    if let Some(plain) = address.to_ipv4_mapped() {
                        return Err(ActionError::field("ip", format!("Use IPv4 form: {plain}.")));
                    }
                    Host::Ipv6(address.octets().to_vec())
                }
            }
        }
        _ => return Err(ActionError::field("host", "Select a host type.")),
    };
    Ok(pb::EndpointHost { host: Some(host) })
}

fn host_name(estate: &Estate, host: &pb::EndpointHost) -> String {
    let address = estate.endpoint_address(&pb::Endpoint {
        host: Some(host.clone()),
        ..Default::default()
    });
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
        assert_eq!(describe_tls(spec.tls.as_ref().unwrap()), "domain-1 (acme)");

        let chosen = values("ingress=hub&tls_provider=cdn&tls_ref=cert-9&client_certificate=on");
        let spec = revision(&chosen, "https", 2, Some(&domain), "x").unwrap();
        assert_eq!(
            describe_tls(spec.tls.as_ref().unwrap()),
            "cert-9 (cdn) (mTLS)"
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
