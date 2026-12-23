//! Creates network policies and publishes new rule revisions.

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

const DEFAULT_PROBE_LOCATION: &str = "probe:default";

/// Creates a network policy and its initial revision.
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
        .fold(Step::new("Advanced"), Step::field);
        let proof = proof_fields(None)
            .into_iter()
            .fold(Step::new("Ingress auth"), Step::field);

        Ok(Form::new("Add network policy", cx.page_href("boundaries"))
            .step(
                Step::new("Type")
                    .field(Field::cards("kind", "Type", kinds).required())
                    .field(
                        Field::text("name", "Name")
                            .placeholder("berlin-office")
                            .required()
                            .rule(Rule::MaxLength(100)),
                    ),
            )
            .step(
                Step::new("Network")
                    .field(
                        range_field("cidrs", "Allowed CIDRs", &[])
                            .required()
                            .when("kind", &["source_allowlist"]),
                    )
                    .field(
                        Field::text("provider", "Provider")
                            .placeholder("cloudflare")
                            .required()
                            .when("kind", WITH_ACCOUNT),
                    )
                    .field(
                        Field::text("account", "Account ID")
                            .hint("Lowercase provider account or tenant ID.")
                            .required()
                            .when("kind", WITH_ACCOUNT),
                    )
                    .field(
                        Field::text("resource", "Network ID")
                            .placeholder("vpc-0a1b2c3d")
                            .required()
                            .rule(Rule::MaxLength(512))
                            .when("kind", &["vpn", "vpc", "tunnel"]),
                    )
                    .field(
                        Field::text("listener", "Listener ID")
                            .required()
                            .rule(Rule::MaxLength(512))
                            .when("kind", &["trusted_ingress"]),
                    )
                    .field(
                        range_field("extra_cidrs", "Additional CIDRs", &[])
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
                "Network policy name already exists.".to_string(),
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

        let mut review = Review::planned(response, format!("add network policy {name}."))?
            .change(Change::add("Type", kind_label(kind)))
            .changes(rule_changes(None, &spec))
            .consequence("Verify and activate revision v1 before attaching endpoints.")
            .consequence("Network identity is immutable; only rules can be revised.")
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
            "Network policy added.",
            detail_href(cx, Kind::Policy, &policy.stable_id),
        ))
    }
}

const OPEN_WARNING: &str = "Contains a /0 CIDR matching all addresses on the internet.";

/// Publishes a new revision for an existing network policy.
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
        let mut ranges = range_field("cidrs", "Allowed CIDRs", &base.source_allowlist_cidrs);
        if policy.kind == "source_allowlist" {
            ranges = ranges.required();
        }

        let form = Form::new("New policy revision", detail_href(cx, Kind::Policy, id))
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
        let summary = format!("stage new revision for {}.", policy_name(&policy));
        if changes.iter().all(Option::is_none) {
            return Ok(Review::direct(summary).blocker("No changes made."));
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
            .consequence("Does not affect live traffic until verified and activated.")
            .confirm("Save revision");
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
            "Revision saved.",
            detail_href(cx, Kind::Policy, values.get("id")),
        ))
    }
}

fn range_field(name: &'static str, label: &str, current: &[String]) -> Field {
    Field::code(name, label, 6)
        .hint("One IP or CIDR per line (e.g. 203.0.113.0/24).")
        .help("Single IPs and unaligned ranges are normalized, sorted, and deduplicated.")
        .value(current.join("\n"))
}

fn encryption_field(on: bool) -> Field {
    Field::switch("protected", "Require encryption")
        .hint("Disable only if the underlying network encrypts transport.")
        .on(on)
}

fn probe_field(current: &str) -> Field {
    Field::text("probe", "Probe location")
        .value(if current.is_empty() {
            DEFAULT_PROBE_LOCATION
        } else {
            current
        })
        .required()
        .rule(Rule::MaxLength(512))
}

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
            "Ingress auth",
            vec![
                Choice::new("none", "None")
                    .about("Direct client connection or network-only check."),
                Choice::new("mtls", "mTLS").about("Proxy presents a client certificate."),
                Choice::new("signed", "Signed assertion").about("Proxy attaches a signed token."),
            ],
        )
        .value(mode)
        .required(),
        Field::text("ca", "CA secret ref")
            .placeholder("vault://network/proxy-ca/v1")
            .value(mtls.ca_secret_ref)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["mtls"]),
        Field::area("sans", "Client SANs", 3)
            .hint("One per line. Blank accepts any cert from CA.")
            .placeholder("proxy.internal.example.com")
            .value(mtls.client_sans.join("\n"))
            .when("proof", &["mtls"]),
        Field::text("issuer", "Issuer")
            .placeholder("https://access.example.com")
            .value(signed.issuer)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["signed"]),
        Field::text("audience", "Audience")
            .value(signed.audience)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["signed"]),
        Field::text("key_ref", "Key secret ref")
            .placeholder("vault://network/access-key/v1")
            .value(signed.verification_key_secret_ref)
            .required()
            .rule(Rule::MaxLength(512))
            .when("proof", &["signed"]),
    ]
}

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
                "Use lowercase ASCII letters, digits, hyphens, or underscores.",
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
        _ => return Err(ActionError::field("kind", "Select a network policy type.")),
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
            "Optional"
        }
        .to_string()
    };
    let ranges = |spec: &pb::NetworkPolicyRevisionSpec| {
        if spec.source_allowlist_cidrs.is_empty() {
            "Any in network".to_string()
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
        compare("Allowed CIDRs", &ranges),
        compare("Encryption", &encryption),
        compare("Ingress auth", &proof),
        compare("Probe location", &probe),
    ]
}

fn describe_proof(ingress: Option<&pb::TrustedIngressConfiguration>) -> String {
    use pb::trusted_ingress_configuration::Configuration;

    match ingress.and_then(|ingress| ingress.configuration.as_ref()) {
        Some(Configuration::Mtls(mtls)) => {
            let names = if mtls.client_sans.is_empty() {
                "any SAN".to_string()
            } else {
                mtls.client_sans.join(", ")
            };
            format!("mTLS ({}, {names})", mtls.ca_secret_ref)
        }
        Some(Configuration::SignedAssertion(signed)) => format!(
            "Signed assertion ({} → {}, {})",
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
