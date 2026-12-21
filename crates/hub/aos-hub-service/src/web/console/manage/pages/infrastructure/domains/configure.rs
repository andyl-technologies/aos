//! Adds domains, points their DNS, chooses certificates, and checks them.

use std::net::IpAddr;

use aos_hub_api as pb;

use super::super::common::plain_warnings;
use super::super::estate::{Estate, Kind, detail_href};
use super::{check_obstacle, record_type};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

async fn owned_domain(cx: &Cx, id: &str) -> Result<(Estate, pb::Domain), PageError> {
    let estate = Estate::load(cx, &[Kind::Domain, Kind::Endpoint]).await?;
    let domain = estate
        .domain(id)
        .filter(|domain| estate.owns(&domain.owner_scope_key))
        .cloned()
        .ok_or(PageError::NotFound)?;
    Ok((estate, domain))
}

/// Registers a hostname.
pub(in super::super) struct AddDomain;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddDomain {
    fn meta(&self) -> Meta {
        Meta {
            key: "domain-add",
            permission: "domain.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new("Add a domain", cx.page_href("domains"))
            .intro("Start with the hostname. The Hub then shows you which DNS record to create and checks that it works.")
            .field(
                Field::text("hostname", "Hostname")
                    .hint("Use a hostname under a domain you control. A new subdomain is safest, because an existing website keeps working.")
                    .placeholder("packages.example.com")
                    .required()
                    .rule(Rule::Hostname),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let Ok(hostname) = aos_hub_db::db::canonical_delivery_hostname(values.get("hostname"))
        else {
            errors.insert(
                "hostname".to_string(),
                "Enter a hostname, like packages.example.com.".to_string(),
            );
            return Ok(errors);
        };
        let estate = Estate::load(cx, &[Kind::Domain]).await?;
        if estate
            .domains
            .iter()
            .any(|domain| domain.hostname == hostname)
        {
            errors.insert(
                "hostname".to_string(),
                "You already added this hostname.".to_string(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let hostname = aos_hub_db::db::canonical_delivery_hostname(values.get("hostname"))
            .map_err(|_| {
                ActionError::field("hostname", "Enter a hostname, like packages.example.com.")
            })?;
        let planned = cx
            .svc
            .plan_create_domain(
                cx.auth(),
                pb::PlanDomainMutationRequest {
                    owner_scope_key: cx.scope_key().await?,
                    hostname: hostname.clone(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await;
        let response = match planned {
            Err(RpcError::AlreadyExists(_)) => {
                return Err(ActionError::field(
                    "hostname",
                    "This hostname is already used on this Hub, possibly by another organization. Ask the Hub's operators if you think it's yours.",
                ));
            }
            planned => planned?,
        };
        Ok(
            Review::planned(response, format!("add the domain {hostname}."))?
                .change(Change::add("Hostname", hostname))
                .consequence("Nothing is served from it yet. Next, you point its DNS and choose a certificate.")
                .consequence("You can't rename a domain. To use another hostname, add it separately.")
                .confirm("Add domain"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let domain = cx
            .svc
            .create_domain(cx.auth(), confirm!(confirmed, ApplyDomainMutationRequest))
            .await?
            .domain
            .unwrap_or_default();
        Ok(Receipt::done(
            "Domain added. Next, point its DNS",
            detail_href(cx, Kind::Domain, &domain.stable_id),
        ))
    }
}

/// Says where a hostname leads and who maintains the record.
pub(in super::super) struct ConfigureDns;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ConfigureDns {
    fn meta(&self) -> Meta {
        Meta {
            key: "domain-dns",
            permission: "domain.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        use pb::dns_configuration::Configuration;

        let id = values.get("id");
        let (_, domain) = owned_domain(cx, id).await?;
        let current = domain
            .desired
            .and_then(|desired| desired.dns_configuration)
            .and_then(|configuration| configuration.configuration);
        let managed = match &current {
            Some(Configuration::HubManaged(managed)) => managed.clone(),
            _ => pb::HubManagedDnsConfiguration {
                ttl_seconds: DEFAULT_TTL,
                ..Default::default()
            },
        };
        let target = match &current {
            Some(Configuration::External(external)) => external.expected_target.clone(),
            Some(Configuration::HubManaged(managed)) => managed.target.clone(),
            // A hostname most often leads to this Hub, unless it is one
            // already, which couldn't point at itself.
            None => hub_hostname(&cx.deps.external_url)
                .filter(|hub| *hub != domain.hostname)
                .unwrap_or_default(),
        };
        let mode = match &current {
            Some(Configuration::HubManaged(_)) => "managed",
            _ => "external",
        };

        Ok(Form::new(
            format!("Point {}", domain.hostname),
            detail_href(cx, Kind::Domain, id),
        )
        .field(Field::hidden("id", id))
        .field(
            Field::cards(
                "mode",
                "Who creates the DNS record?",
                vec![
                    Choice::new("external", "I do, at my DNS provider")
                        .about("Recommended. The next page shows the exact record to copy."),
                    Choice::new("managed", "Automation connected to this Hub")
                        .about("Only if your Hub's operator runs a DNS controller that applies records for you."),
                ],
            )
            .value(mode)
            .required(),
        )
        .field(
            Field::text("target", "Where should it lead?")
                .hint("The hostname or IP address of whatever answers: this Hub, a CDN, or a load balancer.")
                .help("The Hub also uses this to check the record later. If you use a CDN, enter the hostname the CDN gives you.")
                .value(target)
                .required()
                .rule(Rule::MaxLength(253)),
        )
        .field(
            Field::text("provider", "DNS provider")
                .hint("The name your operator gave the DNS controller, in lowercase.")
                .placeholder("cloudflare")
                .value(managed.provider)
                .required()
                .when("mode", &["managed"]),
        )
        .field(
            Field::text("zone", "Zone ID")
                .hint("How the DNS provider identifies the domain the record goes into. Cloudflare shows it on the domain's overview page.")
                .value(managed.zone_id)
                .required()
                .when("mode", &["managed"]),
        )
        .field(
            Field::duration("ttl", "Remember the record for")
                .help("How long other computers keep using their copy of the record. Shorter makes later changes take effect faster.")
                .base_units(i64::from(managed.ttl_seconds))
                .required()
                .when("mode", &["managed"]),
        ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let (_, domain) = owned_domain(cx, values.get("id")).await?;
        let mut errors = Errors::new();
        if let Err(ActionError::Field(field, problem)) = dns(&domain.hostname, values) {
            errors.insert(field.to_string(), problem);
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        use pb::dns_configuration::Configuration;

        let id = values.get("id");
        let (_, domain) = owned_domain(cx, id).await?;
        let configuration = dns(&domain.hostname, values)?;
        let previous = domain
            .desired
            .as_ref()
            .and_then(|desired| desired.dns_configuration.as_ref());
        let before = previous.map_or_else(|| "Not set up".to_string(), describe_dns);
        let after = describe_dns(&configuration);
        let external = matches!(
            configuration.configuration,
            Some(Configuration::External(_))
        );
        let response = cx
            .svc
            .plan_configure_domain_dns(
                cx.auth(),
                pb::PlanDomainDnsRequest {
                    stable_id: id.to_string(),
                    configuration: Some(configuration),
                    expected_resource_version: domain.resource_version.clone(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review =
            Review::planned(response, format!("change where {} leads.", domain.hostname))?
                .changes([Change::update("DNS record", before, after)])
                .confirm("Save");
        plain_warnings(&mut review.warnings);
        Ok(if external {
            review.consequence("The Hub doesn't change your DNS. After this, create the record at your DNS provider.")
        } else {
            review.consequence("The connected DNS automation has to apply the record. The Hub itself doesn't call your DNS provider.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .configure_domain_dns(
                cx.auth(),
                confirm!(confirmed, ApplyDomainConfigurationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "DNS settings saved",
            detail_href(cx, Kind::Domain, values.get("id")),
        ))
    }
}

const DEFAULT_TTL: u32 = 300;

fn hub_hostname(external_url: &str) -> Option<String> {
    url::Url::parse(external_url)
        .ok()?
        .host_str()
        .map(|host| host.trim_matches(['[', ']']).to_string())
}

fn dns(hostname: &str, values: &Values) -> Result<pb::DnsConfiguration, ActionError> {
    use pb::dns_configuration::Configuration;

    let typed = values.get("target").trim_end_matches('.');
    let target = if let Ok(address) = typed.parse::<IpAddr>() {
        address.to_string()
    } else {
        aos_hub_db::db::canonical_delivery_hostname(typed).map_err(|_| {
            ActionError::field(
                "target",
                "Enter a hostname like cdn.example.net or an IP address, without https://.",
            )
        })?
    };
    if target == hostname {
        return Err(ActionError::field(
            "target",
            "A hostname can't lead to itself. Enter what should answer for it.",
        ));
    }
    if values.get("mode") != "managed" {
        return Ok(pb::DnsConfiguration {
            configuration: Some(Configuration::External(pb::ExternalDnsConfiguration {
                expected_target: target,
            })),
        });
    }

    let provider = values.get("provider");
    if !is_token(provider) {
        return Err(ActionError::field("provider", TOKEN_ADVICE));
    }
    let ttl_seconds = values
        .quantity("ttl")
        .and_then(|seconds| u32::try_from(seconds).ok())
        .filter(|seconds| (30..=86_400 * 7).contains(seconds))
        .ok_or_else(|| ActionError::field("ttl", "Choose between 30 seconds and 7 days."))?;
    Ok(pb::DnsConfiguration {
        configuration: Some(Configuration::HubManaged(pb::HubManagedDnsConfiguration {
            provider: provider.to_string(),
            zone_id: values.get("zone").to_string(),
            // The only mode the Hub stores. The record type follows from the
            // target.
            record_mode: "managed".to_string(),
            target,
            ttl_seconds,
        })),
    })
}

const TOKEN_ADVICE: &str = "Use lowercase letters, numbers, hyphens, or underscores.";

/// Returns whether the service accepts `value` as a provider name.
fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn describe_dns(configuration: &pb::DnsConfiguration) -> String {
    use pb::dns_configuration::Configuration;

    match &configuration.configuration {
        Some(Configuration::External(external)) => format!(
            "{} record to {}, created by you",
            record_type(&external.expected_target),
            external.expected_target
        ),
        Some(Configuration::HubManaged(managed)) => format!(
            "{} record to {}, applied through {} in zone {}, remembered for {}",
            record_type(&managed.target),
            managed.target,
            managed.provider,
            managed.zone_id,
            ui::duration(i64::from(managed.ttl_seconds))
        ),
        None => "Not set up".to_string(),
    }
}

/// Chooses how a hostname gets its certificate.
pub(in super::super) struct ConfigureCertificate;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ConfigureCertificate {
    fn meta(&self) -> Meta {
        Meta {
            key: "domain-certificate",
            permission: "domain.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        use pb::certificate_configuration::Configuration;

        let id = values.get("id");
        let (_, domain) = owned_domain(cx, id).await?;
        let desired = domain.desired.unwrap_or_default();
        let current = desired
            .certificate_configuration
            .and_then(|configuration| configuration.configuration);
        // The same automation that manages the DNS record usually answers the
        // certificate authority's ownership question.
        let dns_provider = match desired
            .dns_configuration
            .and_then(|configuration| configuration.configuration)
        {
            Some(pb::dns_configuration::Configuration::HubManaged(managed)) => managed.provider,
            _ => String::new(),
        };
        let (mode, issuer, challenge, reference) = match current {
            Some(Configuration::External(external)) => (
                "external",
                "acme".to_string(),
                dns_provider,
                external.certificate_secret_ref,
            ),
            Some(Configuration::HubManaged(managed)) => (
                "managed",
                managed.issuer,
                managed.dns_challenge_provider,
                String::new(),
            ),
            None => ("", "acme".to_string(), dns_provider, String::new()),
        };

        Ok(Form::new(
            format!("Certificate for {}", domain.hostname),
            detail_href(cx, Kind::Domain, id),
        )
        .field(Field::hidden("id", id))
        .field(
            Field::cards(
                "mode",
                "Where does the certificate come from?",
                vec![
                    Choice::new("external", "I manage it")
                        .about("Your CDN, load balancer, or team obtains and renews the certificate."),
                    Choice::new("managed", "Automation connected to this Hub")
                        .about("A certificate controller your Hub's operator runs gets and renews it, using DNS to prove that you own the hostname."),
                ],
            )
            .value(mode)
            .required(),
        )
        .field(
            Field::text("reference", "Where is the certificate kept?")
                .hint("A name or address your team recognizes, such as a path in your secret manager or the CDN's certificate ID. Never paste the certificate or its key.")
                .placeholder("vault://certificates/packages/v1")
                .value(reference)
                .required()
                .rule(Rule::MaxLength(512))
                .when("mode", &["external"]),
        )
        .field(
            Field::text("issuer", "Issued by")
                .hint("Your operator's name for the certificate authority. The usual one is acme, the protocol Let's Encrypt uses.")
                .value(issuer)
                .required()
                .when("mode", &["managed"]),
        )
        .field(
            Field::text("challenge", "Prove ownership through")
                .hint("The DNS provider where the automation can add a temporary record.")
                .placeholder("cloudflare")
                .value(challenge)
                .required()
                .when("mode", &["managed"]),
        ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if let Err(ActionError::Field(field, problem)) = certificate(values) {
            errors.insert(field.to_string(), problem);
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (_, domain) = owned_domain(cx, id).await?;
        let configuration = certificate(values)?;
        let before = domain
            .desired
            .as_ref()
            .and_then(|desired| desired.certificate_configuration.as_ref())
            .map_or_else(|| "Not set up".to_string(), describe_certificate);
        let after = describe_certificate(&configuration);
        let response = cx
            .svc
            .plan_configure_domain_certificate(
                cx.auth(),
                pb::PlanDomainCertificateRequest {
                    stable_id: id.to_string(),
                    configuration: Some(configuration),
                    expected_resource_version: domain.resource_version.clone(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(
            response,
            format!("change the certificate settings of {}.", domain.hostname),
        )?
        .changes([Change::update("Certificate", before, after)])
        .confirm("Save");
        plain_warnings(&mut review.warnings);
        Ok(review.consequence(
            "This records where the certificate comes from. It doesn't install one or interrupt the current one.",
        ))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .configure_domain_certificate(
                cx.auth(),
                confirm!(confirmed, ApplyDomainConfigurationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Certificate settings saved",
            detail_href(cx, Kind::Domain, values.get("id")),
        ))
    }
}

fn certificate(values: &Values) -> Result<pb::CertificateConfiguration, ActionError> {
    use pb::certificate_configuration::Configuration;

    let configuration = if values.get("mode") == "managed" {
        let (issuer, challenge) = (values.get("issuer"), values.get("challenge"));
        if !is_token(issuer) {
            return Err(ActionError::field("issuer", TOKEN_ADVICE));
        }
        if !is_token(challenge) {
            return Err(ActionError::field("challenge", TOKEN_ADVICE));
        }
        Configuration::HubManaged(pb::HubManagedCertificateConfiguration {
            issuer: issuer.to_string(),
            dns_challenge_provider: challenge.to_string(),
        })
    } else {
        let reference = values.get("reference");
        if values.raw("reference").contains("-----BEGIN") {
            return Err(ActionError::field(
                "reference",
                "This is the certificate or key itself. Enter only where it's kept.",
            ));
        }
        Configuration::External(pb::ExternalCertificateConfiguration {
            certificate_secret_ref: reference.to_string(),
        })
    };
    Ok(pb::CertificateConfiguration {
        configuration: Some(configuration),
    })
}

fn describe_certificate(configuration: &pb::CertificateConfiguration) -> String {
    use pb::certificate_configuration::Configuration;

    match &configuration.configuration {
        Some(Configuration::HubManaged(managed)) => format!(
            "Renewed automatically by {}, proving ownership through {}",
            managed.issuer, managed.dns_challenge_provider
        ),
        Some(Configuration::External(external)) => {
            format!(
                "Managed by you, kept at {}",
                external.certificate_secret_ref
            )
        }
        None => "Not set up".to_string(),
    }
}

/// Checks DNS and the certificate from the outside.
pub(in super::super) struct CheckDomain;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CheckDomain {
    fn meta(&self) -> Meta {
        Meta {
            key: "domain-check",
            permission: "domain.manage",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let (_, domain) = owned_domain(cx, id).await?;
        Ok(Form::new(
            format!("Check {}", domain.hostname),
            detail_href(cx, Kind::Domain, id),
        )
        .intro("The Hub looks up the DNS record and connects over HTTPS, the way a client would. Nothing changes.")
        .field(Field::hidden("id", id))
        .submit("Check now"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (estate, domain) = owned_domain(cx, id).await?;
        let summary = format!("check {}.", domain.hostname);
        if let Some(obstacle) = check_obstacle(&estate, &domain) {
            return Ok(Review::direct(summary).blocker(obstacle));
        }
        let response = cx
            .svc
            .plan_verify_domain(
                cx.auth(),
                pb::PlanVerifyDomainRequest {
                    stable_id: id.to_string(),
                    expected_resource_version: domain.resource_version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, summary)?.confirm("Check now");
        plain_warnings(&mut review.warnings);
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .verify_domain(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Check started",
            detail_href(cx, Kind::Domain, values.get("id")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem_field(body: &str) -> &'static str {
        match dns("a.example.com", &Values::from_body(body.as_bytes())) {
            Err(ActionError::Field(field, _)) => field,
            other => panic!("expected a field problem, got {other:?}"),
        }
    }

    #[test]
    fn dns_targets_are_canonical_and_never_point_at_themselves() {
        let configured = dns(
            "a.example.com",
            &Values::from_body(b"mode=external&target=CDN.Example.NET."),
        )
        .unwrap();
        assert_eq!(
            describe_dns(&configured),
            "CNAME record to cdn.example.net, created by you"
        );
        assert_eq!(
            problem_field("mode=external&target=a.example.com"),
            "target"
        );
        assert_eq!(
            problem_field("mode=external&target=https://x.example"),
            "target"
        );
    }

    #[test]
    fn managed_dns_uses_the_only_mode_the_service_stores() {
        let body =
            b"mode=managed&target=203.0.113.5&provider=cloudflare&zone=z1&ttl=5&ttl__unit=60";
        let configured = dns("a.example.com", &Values::from_body(body)).unwrap();
        let Some(pb::dns_configuration::Configuration::HubManaged(managed)) =
            configured.configuration
        else {
            panic!("expected managed DNS");
        };
        assert_eq!(managed.record_mode, "managed");
        assert_eq!(managed.ttl_seconds, 300);
        assert_eq!(
            problem_field("mode=managed&target=x.example&provider=Cloud Flare&zone=z&ttl=300"),
            "provider"
        );
        assert_eq!(
            problem_field("mode=managed&target=x.example&provider=cf&zone=z&ttl=1"),
            "ttl"
        );
    }

    #[test]
    fn a_pasted_certificate_is_refused() {
        let pasted = Values::from_body(b"mode=external&reference=-----BEGIN CERTIFICATE-----");
        assert!(matches!(
            certificate(&pasted),
            Err(ActionError::Field("reference", _))
        ));
    }

    #[test]
    fn the_hub_is_the_default_destination() {
        assert_eq!(
            hub_hostname("https://hub.example.com:8443/x").as_deref(),
            Some("hub.example.com")
        );
        assert_eq!(hub_hostname("not a url"), None);
    }
}
