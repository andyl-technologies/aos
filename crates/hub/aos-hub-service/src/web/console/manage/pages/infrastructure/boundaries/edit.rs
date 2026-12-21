//! Creates network policies and writes new versions of their rules.

use aos_hub_api as pb;

use super::super::common::{check_id, id_field};
use super::super::estate::{Estate, Kind, detail_href, new_id, policy_name};
use super::{KINDS, cidr, kind_label, revisions};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

/// Name recorded for where checks run, when nobody chose a specific one.
///
/// The service requires a value, and says so only when the change is applied.
const DEFAULT_PROBE_LOCATION: &str = "probe:default";

/// Creates a network policy together with its first version.
pub(in super::super) struct AddPolicy;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddPolicy {
    fn meta(&self) -> Meta {
        Meta {
            key: "policy-create",
            permission: "network_policy.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        const WITH_ACCOUNT: &[&str] = &["vpn", "vpc", "tunnel", "trusted_ingress"];

        let kinds = KINDS
            .iter()
            .map(|(key, label, about)| Choice::new(*key, *label).about(*about))
            .collect();
        let advanced = [
            encryption_field(true),
            probe_field(DEFAULT_PROBE_LOCATION),
            id_field(Kind::Policy),
        ]
        .into_iter()
        .fold(
            Step::new("Advanced").about("The suggested answers suit most setups."),
            Step::field,
        );
        let proof = proof_fields(None).into_iter().fold(
            Step::new("Proxy").about(
                "Only needed when a proxy in front of the endpoint checks who is connecting. The Hub then has to be sure that a request really came through it.",
            ),
            Step::field,
        );

        Ok(Form::new("Add a network policy", cx.page_href("boundaries"))
            .intro("Describe a network once, then reuse it for every endpoint that only that network should reach.")
            .step(
                Step::new("Who can connect")
                    .field(Field::cards("kind", "Who should be able to connect?", kinds).required())
                    .field(
                        Field::text("name", "Name")
                            .hint("Something people recognize, like Berlin office.")
                            .required()
                            .rule(Rule::MaxLength(100)),
                    ),
            )
            .step(
                Step::new("The network")
                    .field(
                        range_field("cidrs", "Allowed IP addresses", &[])
                            .required()
                            .when("kind", &["source_allowlist"]),
                    )
                    .field(
                        Field::text("provider", "Who provides the network?")
                            .hint("A short lowercase name, like cloudflare, aws, or tailscale.")
                            .placeholder("cloudflare")
                            .required()
                            .when("kind", WITH_ACCOUNT),
                    )
                    .field(
                        Field::text("account", "Account or tenant ID")
                            .hint("How the provider identifies your account, in lowercase.")
                            .required()
                            .when("kind", WITH_ACCOUNT),
                    )
                    .field(
                        Field::text("resource", "ID of the network")
                            .hint("The provider's own ID for the VPN, cloud network, or tunnel, like vpc-0a1b2c3d.")
                            .required()
                            .rule(Rule::MaxLength(512))
                            .when("kind", &["vpn", "vpc", "tunnel"]),
                    )
                    .field(
                        Field::text("listener", "ID of the proxy's listener")
                            .hint("How the provider identifies the exact address your proxy listens on.")
                            .required()
                            .rule(Rule::MaxLength(512))
                            .when("kind", &["trusted_ingress"]),
                    )
                    .field(
                        range_field("extra_cidrs", "Also limit to these IP addresses", &[])
                            .when("kind", WITH_ACCOUNT),
                    ),
            )
            .step(proof)
            .step(advanced))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = rule_errors(values, ranges_field(values));
        check_id(values, &mut errors);
        if let Err(ActionError::Field(field, problem)) = identity(values, "draft") {
            errors.insert(field.to_string(), problem);
        }

        let estate = Estate::load(cx, &[Kind::Policy]).await?;
        let taken = estate.policies.iter().any(|policy| {
            estate.owns(&policy.owner_scope_key) && policy.name == values.get("name")
        });
        if taken {
            errors.insert(
                "name".to_string(),
                "You already have a network policy with this name.".to_string(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("name");
        let kind = values.get("kind");
        let stable_id = new_id(Kind::Policy, name, values.optional("permanent_id"), key);
        let spec = spec(values, ranges_field(values))?;
        let response = cx
            .svc
            .plan_create_network_policy(
                cx.auth(),
                pb::PlanNetworkPolicyMutationRequest {
                    // The list needs an identity of its own; the policy's is
                    // already unique.
                    identity: Some(identity(values, &stable_id)?),
                    stable_id,
                    owner_scope_key: cx.scope_key().await?,
                    name: name.to_string(),
                    kind: kind.to_string(),
                    initial_revision: Some(spec.clone()),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await?;

        let mut review = Review::planned(response, format!("add the network policy {name}."))?
            .change(Change::add("Who can connect", kind_label(kind)))
            .changes(rule_changes(None, &spec))
            .consequence("Nothing uses it yet, so nobody loses access.")
            .consequence("Before it can take effect, the system that runs the network has to confirm that the network matches. Then you put it into effect.")
            .consequence("You can change the rules later, but not which network this is.")
            .confirm("Add network policy");
        if cidr::admits_everyone(&spec.source_allowlist_cidrs) {
            review = review.warning(OPEN_WARNING);
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let policy = cx
            .svc
            .create_network_policy(
                cx.auth(),
                confirm!(confirmed, ApplyNetworkPolicyMutationRequest),
            )
            .await?
            .network_policy
            .unwrap_or_default();
        Ok(Receipt::done(
            "Network policy added",
            detail_href(cx, Kind::Policy, &policy.stable_id),
        ))
    }
}

const OPEN_WARNING: &str = "The list includes a range ending in /0, which lets everyone in. Remove it unless you mean that.";

/// Writes a new version of a policy's rules.
pub(in super::super) struct RevisePolicy;

impl RevisePolicy {
    async fn load(
        &self,
        cx: &Cx,
        id: &str,
    ) -> Result<(pb::NetworkPolicy, pb::NetworkPolicyRevisionSpec), PageError> {
        let estate = Estate::load(cx, &[Kind::Policy]).await?;
        let policy = estate
            .policy(id)
            .filter(|policy| estate.owns(&policy.owner_scope_key) && policy.kind != "public")
            .cloned()
            .ok_or(PageError::NotFound)?;
        let revisions = revisions(cx, id).await?;
        // Start from what is in effect. Before that exists, start from the
        // latest draft.
        let base = revisions
            .iter()
            .find(|revision| revision.revision == policy.default_revision)
            .or_else(|| revisions.first())
            .and_then(|revision| revision.spec.clone())
            .unwrap_or_default();
        Ok((policy, base))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RevisePolicy {
    fn meta(&self) -> Meta {
        Meta {
            key: "policy-revise",
            permission: "network_policy.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let (policy, base) = self.load(cx, id).await?;
        let mut ranges = range_field(
            "cidrs",
            "Allowed IP addresses",
            &base.source_allowlist_cidrs,
        );
        if policy.kind == "source_allowlist" {
            ranges = ranges.required();
        }

        let form = Form::new(
            format!("Change the rules of {}", policy_name(&policy)),
            detail_href(cx, Kind::Policy, id),
        )
        .intro("This writes a new version. The current rules stay in effect until you switch.")
        .field(Field::hidden("id", id))
        .field(ranges);
        Ok(proof_fields(base.trusted_ingress.as_ref())
            .into_iter()
            .chain([
                encryption_field(base.protected_transport_required),
                probe_field(&base.probe_location_configuration_ref),
            ])
            .fold(form, Form::field))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(rule_errors(values, "cidrs"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (policy, base) = self.load(cx, id).await?;
        let spec = spec(values, "cidrs")?;
        let changes: Vec<_> = rule_changes(Some(&base), &spec);
        let summary = format!("write new rules for {}.", policy_name(&policy));
        if changes.iter().all(Option::is_none) {
            return Ok(Review::direct(summary)
                .blocker("These are the same rules as before. Change something first."));
        }

        let response = cx
            .svc
            .plan_revise_network_policy(
                cx.auth(),
                pb::PlanNetworkPolicyRevisionRequest {
                    boundary_id: id.to_string(),
                    spec: Some(spec.clone()),
                    expected_resource_version: policy.resource_version,
                    idempotency_key: key.to_string(),
                    update_mask: [
                        "protected_transport_required",
                        "trusted_ingress",
                        "source_allowlist_cidrs",
                        "probe_location_configuration_ref",
                    ]
                    .map(str::to_string)
                    .to_vec(),
                },
            )
            .await?;
        let mut review = Review::planned(response, summary)?
            .changes(changes)
            .consequence("Nobody's access changes yet. The new version waits until the network is confirmed and you put it into effect.")
            .confirm("Save new version");
        if cidr::admits_everyone(&spec.source_allowlist_cidrs) {
            review = review.warning(OPEN_WARNING);
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .revise_network_policy(
                cx.auth(),
                confirm!(confirmed, ApplyNetworkPolicyRevisionRequest),
            )
            .await?;
        Ok(Receipt::done(
            "New version saved",
            detail_href(cx, Kind::Policy, values.get("id")),
        ))
    }
}

fn range_field(name: &'static str, label: &str, current: &[String]) -> Field {
    Field::code(name, label, 6)
        .hint("One address or range per line, like 203.0.113.7 or 203.0.113.0/24.")
        .help("A range is written with a slash. The smaller the number after it, the more addresses it covers: 203.0.113.0/24 covers the 256 addresses from 203.0.113.0 to 203.0.113.255. The Hub sorts the list and removes duplicates for you.")
        .value(current.join("\n"))
}

fn encryption_field(on: bool) -> Field {
    Field::switch(
        "protected",
        "Require encryption all the way to the endpoint",
    )
    .hint("Leave this on unless the network itself already encrypts everything, as a VPN does.")
    .on(on)
}

fn probe_field(current: &str) -> Field {
    Field::text("probe", "Check from")
        .hint("The name of the location that confirms the network matches. Keep the suggestion unless your operator gave you another name.")
        .value(if current.is_empty() {
            DEFAULT_PROBE_LOCATION
        } else {
            current
        })
        .required()
        .rule(Rule::MaxLength(512))
}

/// Asks how a proxy proves that a request came through it.
fn proof_fields(current: Option<&pb::TrustedIngressConfiguration>) -> Vec<Field> {
    use pb::trusted_ingress_configuration::Configuration;

    let mut mode = "none";
    let mut mtls = pb::MtlsTrustedIngress::default();
    let mut signed = pb::SignedAssertionTrustedIngress::default();
    match current.and_then(|current| current.configuration.as_ref()) {
        Some(Configuration::Mtls(found)) => {
            mode = "mtls";
            mtls = found.clone();
        }
        Some(Configuration::SignedAssertion(found)) => {
            mode = "signed";
            signed = found.clone();
        }
        Some(Configuration::None(_)) | None => {}
    }

    vec![
        Field::cards(
            "proof",
            "How does the proxy prove itself?",
            vec![
                Choice::new("none", "There is no proxy")
                    .about("Clients connect directly, or the network alone decides."),
                Choice::new("mtls", "With a certificate")
                    .about("The proxy presents a client certificate, also called mutual TLS."),
                Choice::new("signed", "With a signed statement")
                    .about("The proxy adds a signed token to each request."),
            ],
        )
        .value(mode)
        .required(),
        Field::text("ca", "Where is the certificate authority kept?")
            .hint("The location in your secret manager of the authority that signs the proxy's certificate.")
            .placeholder("vault://network/proxy-ca/v1")
            .value(mtls.ca_secret_ref)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["mtls"]),
        Field::area("sans", "Accepted certificate names", 3)
            .hint("One per line. Leave blank to accept any certificate from that authority.")
            .placeholder("proxy.internal.example.com")
            .value(mtls.client_sans.join("\n"))
            .when("proof", &["mtls"]),
        Field::text("issuer", "Who signs the statement?")
            .hint("The issuer your proxy writes into its tokens, often an address.")
            .placeholder("https://access.example.com")
            .value(signed.issuer)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["signed"]),
        Field::text("audience", "Who is it for?")
            .hint("The audience your proxy writes into its tokens, so that a token for another service isn't accepted here.")
            .value(signed.audience)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["signed"]),
        Field::text("key_ref", "Where is the verification key kept?")
            .hint("The location in your secret manager of the key that checks the signature.")
            .placeholder("vault://network/access-key/v1")
            .value(signed.verification_key_secret_ref)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["signed"]),
    ]
}

/// Returns which address list applies to the chosen kind of network.
fn ranges_field(values: &Values) -> &'static str {
    if values.get("kind") == "source_allowlist" {
        "cidrs"
    } else {
        "extra_cidrs"
    }
}

fn rule_errors(values: &Values, ranges: &'static str) -> Errors {
    match spec(values, ranges) {
        Err(ActionError::Field(field, problem)) => Errors::from([(field.to_string(), problem)]),
        _ => Errors::new(),
    }
}

fn spec(
    values: &Values,
    ranges: &'static str,
) -> Result<pb::NetworkPolicyRevisionSpec, ActionError> {
    use pb::trusted_ingress_configuration::Configuration;

    let source_allowlist_cidrs =
        cidr::parse(values.raw(ranges)).map_err(|problem| ActionError::field(ranges, problem))?;
    let configuration = match values.get("proof") {
        "mtls" => Configuration::Mtls(pb::MtlsTrustedIngress {
            ca_secret_ref: values.get("ca").to_string(),
            client_sans: values.lines("sans"),
        }),
        "signed" => Configuration::SignedAssertion(pb::SignedAssertionTrustedIngress {
            issuer: values.get("issuer").to_string(),
            audience: values.get("audience").to_string(),
            verification_key_secret_ref: values.get("key_ref").to_string(),
        }),
        _ => Configuration::None(true),
    };
    Ok(pb::NetworkPolicyRevisionSpec {
        protected_transport_required: values.flag("protected"),
        trusted_ingress: Some(pb::TrustedIngressConfiguration {
            configuration: Some(configuration),
        }),
        source_allowlist_cidrs,
        probe_location_configuration_ref: values.get("probe").to_string(),
    })
}

fn identity(values: &Values, stable_id: &str) -> Result<pb::NetworkPolicyIdentity, ActionError> {
    use pb::network_policy_identity::Identity;

    let kind = values.get("kind");
    if kind == "source_allowlist" {
        return Ok(pb::NetworkPolicyIdentity {
            identity: Some(Identity::SourceAllowlistId(stable_id.to_string())),
        });
    }

    let lowercase = |name: &'static str, limit: usize, extra: &[u8]| {
        let value = values.get(name);
        let valid = !value.is_empty()
            && value.len() <= limit
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'_')
                    || extra.contains(&byte)
            });
        if valid {
            Ok(value.to_string())
        } else {
            Err(ActionError::field(
                name,
                "Use lowercase letters, numbers, hyphens, or underscores.",
            ))
        }
    };
    let provider = lowercase("provider", 64, b"")?;
    let account_or_tenant = lowercase("account", 128, b".:")?;
    let resource_id = values.get("resource").to_string();
    let resource = |resource_id| pb::ProviderResourceIdentity {
        provider: provider.clone(),
        account_or_tenant: account_or_tenant.clone(),
        resource_id,
    };
    let network = |resource_id, listener_id| pb::ProviderNetworkIdentity {
        provider: provider.clone(),
        account_or_tenant: account_or_tenant.clone(),
        resource_id,
        listener_id,
    };
    let identity = match kind {
        "vpn" => Identity::Vpn(resource(resource_id)),
        "tunnel" => Identity::Tunnel(resource(resource_id)),
        "vpc" => Identity::ProviderNetwork(network(resource_id, String::new())),
        "trusted_ingress" => {
            Identity::TrustedIngress(network(String::new(), values.get("listener").to_string()))
        }
        _ => return Err(ActionError::field("kind", "Choose an option.")),
    };
    Ok(pb::NetworkPolicyIdentity {
        identity: Some(identity),
    })
}

fn rule_changes(
    before: Option<&pb::NetworkPolicyRevisionSpec>,
    after: &pb::NetworkPolicyRevisionSpec,
) -> Vec<Option<Change>> {
    let encryption = |spec: &pb::NetworkPolicyRevisionSpec| {
        if spec.protected_transport_required {
            "Required"
        } else {
            "Not required"
        }
        .to_string()
    };
    let ranges = |spec: &pb::NetworkPolicyRevisionSpec| {
        if spec.source_allowlist_cidrs.is_empty() {
            "Any address in this network".to_string()
        } else {
            spec.source_allowlist_cidrs.join("\n")
        }
    };
    let proof =
        |spec: &pb::NetworkPolicyRevisionSpec| describe_proof(spec.trusted_ingress.as_ref());
    let probe =
        |spec: &pb::NetworkPolicyRevisionSpec| spec.probe_location_configuration_ref.clone();
    let compare = |label: &str, read: &dyn Fn(&pb::NetworkPolicyRevisionSpec) -> String| {
        before.map_or_else(
            || Some(Change::add(label, read(after))),
            |before| Change::update(label, read(before), read(after)),
        )
    };
    vec![
        compare("Allowed IP addresses", &ranges),
        compare("Encryption", &encryption),
        compare("Proxy", &proof),
        compare("Checked from", &probe),
    ]
}

fn describe_proof(ingress: Option<&pb::TrustedIngressConfiguration>) -> String {
    use pb::trusted_ingress_configuration::Configuration;

    match ingress.and_then(|ingress| ingress.configuration.as_ref()) {
        Some(Configuration::Mtls(mtls)) => {
            let names = if mtls.client_sans.is_empty() {
                "any name".to_string()
            } else {
                mtls.client_sans.join(", ")
            };
            format!("Certificate signed by {}, {names}", mtls.ca_secret_ref)
        }
        Some(Configuration::SignedAssertion(signed)) => format!(
            "Statement signed by {} for {}, checked with {}",
            signed.issuer, signed.audience, signed.verification_key_secret_ref
        ),
        Some(Configuration::None(_)) | None => "None".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_for_other_kinds_are_ignored() {
        let values = Values::from_body(
            b"kind=source_allowlist&cidrs=10.0.0.9/8&extra_cidrs=nonsense&probe=probe:default&proof=none&ca=left-over",
        );
        let spec = spec(&values, ranges_field(&values)).unwrap();
        assert_eq!(spec.source_allowlist_cidrs, ["10.0.0.0/8"]);
        assert_eq!(describe_proof(spec.trusted_ingress.as_ref()), "None");
        assert!(!spec.protected_transport_required);
    }

    #[test]
    fn a_bad_range_is_reported_on_the_visible_list() {
        let values = Values::from_body(b"kind=vpn&extra_cidrs=office&probe=x&proof=none");
        let errors = rule_errors(&values, ranges_field(&values));
        assert!(errors["extra_cidrs"].starts_with("Line 1:"));
    }

    #[test]
    fn a_proxy_is_identified_by_its_listener() {
        use pb::network_policy_identity::Identity;

        let values = Values::from_body(
            b"kind=trusted_ingress&provider=cloudflare&account=acme.eu&listener=lb-1&resource=old",
        );
        let Some(Identity::TrustedIngress(found)) = identity(&values, "x").unwrap().identity else {
            panic!("expected a trusted proxy");
        };
        assert_eq!(
            (found.listener_id.as_str(), found.resource_id.as_str()),
            ("lb-1", "")
        );
        let shouting = Values::from_body(b"kind=vpn&provider=AWS&account=a&resource=r");
        assert!(matches!(
            identity(&shouting, "x"),
            Err(ActionError::Field("provider", _))
        ));
    }

    #[test]
    fn unchanged_rules_produce_no_changes() {
        let spec = pb::NetworkPolicyRevisionSpec {
            source_allowlist_cidrs: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        assert!(rule_changes(Some(&spec), &spec).iter().all(Option::is_none));
        assert_eq!(rule_changes(None, &spec).into_iter().flatten().count(), 4);
    }
}
