//! Who may download from an address.
//!
//! One set of fields covers every way to limit access. Which ones apply
//! depends on who sends the bytes, so [`AccessForm`] says which to offer.

use aos_hub_api as pb;

use super::infra::{Infrastructure, is_open};
use crate::web::console::manage::form::{Choice, Errors, Field, Step};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

use pb::delivery_access_policy::Policy;

/// Proof a provider can check: field name, wire kind, label, and explanation.
const PROOFS: [(&str, &str, &str, &str); 4] = [
    (
        "proof_token",
        "bearer-token",
        "Secret for access tokens",
        "Clients send a token in the Authorization header.",
    ),
    (
        "proof_cookie",
        "signed-cookie",
        "Secret for signed cookies",
        "Browsers send a cookie that the provider can verify.",
    ),
    (
        "proof_header",
        "signed-header",
        "Secret for a signed header",
        "Clients send a header that the provider can verify.",
    ),
    (
        "proof_certificate",
        "mtls",
        "Secret for client certificates",
        "Clients identify themselves with a certificate.",
    ),
];

/// Ways to limit access that a form offers.
#[derive(Clone, Copy, Debug)]
pub(super) struct AccessForm {
    /// Offer sign-in, which only the Hub can check.
    pub(super) sign_in: bool,
    /// Whether the content itself is public.
    pub(super) public: bool,
}

impl AccessForm {
    /// Adds the access fields to a step.
    pub(super) fn add(
        self,
        step: Step,
        infrastructure: &Infrastructure,
        current: Option<&pb::DeliveryAccessPolicy>,
    ) -> Step {
        let policy = current.and_then(|current| current.policy.as_ref());
        let selected = policy.map_or_else(|| self.suggested(), kind);
        let step = step.field(
            Field::cards(
                "access",
                "Who can download from this address?",
                self.kinds(),
            )
            .value(selected)
            .required(),
        );
        let step = self.sign_in_fields(step, policy);
        let step = provider_fields(step, policy);
        network_field(step, infrastructure, policy)
    }

    fn suggested(self) -> &'static str {
        match (self.public, self.sign_in) {
            (true, _) => "public",
            (false, true) => "sign_in",
            (false, false) => "provider",
        }
    }

    fn kinds(self) -> Vec<Choice> {
        let mut kinds = vec![Choice::new("public", "Anyone").about(if self.public {
            "Recommended, because the content is public."
        } else {
            "Not possible while the content is private."
        })];
        if self.sign_in {
            kinds.push(
                Choice::new("sign_in", "People with access in the Hub").about(if self.public {
                    "The Hub asks for an access token, even though the content is public."
                } else {
                    "Recommended, because the content is private. The Hub checks each person's access token."
                }),
            );
        }
        kinds.push(Choice::new("provider", "Whoever the CDN or provider lets in").about(
            "The provider checks each request with its own rules. You have to set those up there.",
        ));
        kinds.push(
            Choice::new("network", "People on a private network")
                .about("Only requests from inside a network you choose are answered."),
        );
        kinds
    }

    fn sign_in_fields(self, step: Step, policy: Option<&Policy>) -> Step {
        if !self.sign_in {
            return step;
        }
        let current = match policy {
            Some(Policy::HubAuth(current)) => current.clone(),
            _ => pb::HubAuthPolicy::default(),
        };
        step.field(
            Field::code("people", "Limit to these people or services", 3)
                .hint(
                    "One per line. Leave this empty to let in everyone who has access in the Hub.",
                )
                .value(current.principals.join("\n"))
                .when("access", &["sign_in"]),
        )
        .field(
            Field::code("clients", "Limit to these kinds of clients", 2)
                .hint("One per line. Leave this empty to allow all clients.")
                .value(current.client_classes.join("\n"))
                .when("access", &["sign_in"]),
        )
        .field(
            Field::switch(
                "anonymous_metadata",
                "Show names and versions without signing in",
            )
            .hint("Files still need an access token.")
            .on(current.allow_anonymous_metadata)
            .when("access", &["sign_in"]),
        )
    }
}

fn provider_fields(mut step: Step, policy: Option<&Policy>) -> Step {
    let current = match policy {
        Some(Policy::ExternalProvider(current)) => current.clone(),
        _ => pb::ExternalProviderPolicy::default(),
    };
    step = step
        .field(
            Field::text("provider", "Provider")
                .hint("The service that checks requests.")
                .placeholder("cloudflare-access")
                .value(&current.provider_kind)
                .required()
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_rule", "Name or ID of the provider's rule")
                .hint("As shown in the provider's own settings.")
                .value(&current.resource_id)
                .required()
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_version", "Version of that rule")
                .hint("Change this whenever you change the rule, so that the Hub checks the address again.")
                .value(if current.revision.is_empty() { "1" } else { &current.revision })
                .required()
                .when("access", &["provider"]),
        );
    for (field, wire, label, hint) in PROOFS {
        let secrets = current
            .client_mechanisms
            .iter()
            .filter(|mechanism| mechanism.kind == wire)
            .map(|mechanism| mechanism.verification_secret_ref.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let mut input = Field::text(field, label)
            .hint(hint)
            .value(secrets)
            .when("access", &["provider"]);
        if field == PROOFS[0].0 {
            input = input.help("Enter the name of the secret in your secret store, never the secret itself. Fill in at least one of these four. Separate several names with commas.");
        }
        step = step.field(input);
    }
    step.field(
        Field::code("provider_clients", "Limit to these kinds of clients", 2)
            .hint("One per line. Leave this empty to allow all clients.")
            .value(current.client_classes.join("\n"))
            .when("access", &["provider"]),
    )
}

fn network_field(step: Step, infrastructure: &Infrastructure, policy: Option<&Policy>) -> Step {
    let current = match policy {
        Some(Policy::PrivateNetwork(current)) => current.boundary_id.clone(),
        _ => String::new(),
    };
    let choices = infrastructure
        .networks
        .iter()
        .filter(|network| !is_open(network))
        .map(|network| {
            Choice::new(&network.stable_id, &network.name).about(ui::humanize(&network.kind))
        })
        .collect();
    step.field(
        Field::select("private_network", "Private network", choices)
            .hint("If the list is empty, an administrator has to add or share a private network first.")
            .value(current)
            .required()
            .when("access", &["network"]),
    )
}

/// Returns the form value for a policy.
fn kind(policy: &Policy) -> &'static str {
    match policy {
        Policy::Public(_) => "public",
        Policy::HubAuth(_) => "sign_in",
        Policy::ExternalProvider(_) => "provider",
        Policy::PrivateNetwork(_) => "network",
    }
}

/// Says in a few words who a policy lets in.
pub(super) fn describe(
    policy: Option<&pb::DeliveryAccessPolicy>,
    infrastructure: Option<&Infrastructure>,
) -> String {
    match policy.and_then(|policy| policy.policy.as_ref()) {
        Some(Policy::Public(_)) => "Anyone".to_string(),
        Some(Policy::HubAuth(policy)) => {
            let mut text = if policy.principals.is_empty() {
                "People with access in the Hub".to_string()
            } else {
                format!("Only {}", policy.principals.join(", "))
            };
            if !policy.client_classes.is_empty() {
                text.push_str(&format!(" using {}", policy.client_classes.join(", ")));
            }
            if policy.allow_anonymous_metadata {
                text.push_str(". Names and versions are visible to anyone");
            }
            text
        }
        Some(Policy::ExternalProvider(policy)) => format!(
            "Whoever {} lets in (rule {}, version {})",
            policy.provider_kind, policy.resource_id, policy.revision
        ),
        Some(Policy::PrivateNetwork(policy)) => infrastructure
            .and_then(|infrastructure| infrastructure.network(&policy.boundary_id))
            .map_or_else(
                || "People on a private network".to_string(),
                |network| format!("People on the network {}", network.name),
            ),
        None => "Not recorded".to_string(),
    }
}

/// Checks the relationships between access fields.
pub(super) fn check(values: &Values, form: AccessForm, errors: &mut Errors) {
    if values.get("access") == "public" && !form.public {
        errors.entry("access".into()).or_insert_with(|| {
            "The content is private, so an address can't be open to anyone. Make the content public first, or choose who may download.".into()
        });
    }
    let has_proof = PROOFS
        .iter()
        .any(|(field, ..)| !values.get(field).is_empty());
    if values.get("access") == "provider" && !has_proof {
        errors.insert(
            PROOFS[0].0.into(),
            "Name at least one secret, so the Hub can tell that the provider checked a request."
                .into(),
        );
    }
}

/// Builds the policy from a draft.
pub(super) fn read(values: &Values, infrastructure: &Infrastructure) -> pb::DeliveryAccessPolicy {
    let policy = match values.get("access") {
        "sign_in" => Policy::HubAuth(pb::HubAuthPolicy {
            principals: unique(values.lines("people")),
            client_classes: unique(values.lines("clients")),
            allow_anonymous_metadata: values.flag("anonymous_metadata"),
        }),
        "provider" => Policy::ExternalProvider(pb::ExternalProviderPolicy {
            provider_kind: values.get("provider").to_string(),
            resource_id: values.get("provider_rule").to_string(),
            revision: values.get("provider_version").to_string(),
            client_mechanisms: mechanisms(values),
            client_classes: unique(values.lines("provider_clients")),
        }),
        "network" => {
            let id = values.get("private_network");
            Policy::PrivateNetwork(pb::PrivateNetworkPolicy {
                boundary_id: id.to_string(),
                boundary_revision: infrastructure
                    .network(id)
                    .map_or(0, |network| network.default_revision),
            })
        }
        _ => Policy::Public(true),
    };
    pb::DeliveryAccessPolicy {
        policy: Some(policy),
    }
}

fn mechanisms(values: &Values) -> Vec<pb::ExternalClientMechanism> {
    PROOFS
        .iter()
        .flat_map(|(field, wire, ..)| {
            let names = values
                .get(field)
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .collect();
            unique(names)
                .into_iter()
                .map(|name| pb::ExternalClientMechanism {
                    kind: (*wire).to_string(),
                    verification_secret_ref: name,
                })
        })
        .collect()
}

/// Sorts and removes duplicates, as the service's canonical form expects.
fn unique(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE: AccessForm = AccessForm {
        sign_in: true,
        public: false,
    };

    #[test]
    fn private_content_never_suggests_or_accepts_open_access() {
        assert_eq!(PRIVATE.suggested(), "sign_in");
        let mut errors = Errors::new();
        check(&Values::from_body(b"access=public"), PRIVATE, &mut errors);
        assert!(errors.contains_key("access"));
    }

    #[test]
    fn a_provider_needs_at_least_one_proof() {
        let mut errors = Errors::new();
        check(&Values::from_body(b"access=provider"), PRIVATE, &mut errors);
        assert!(errors.contains_key("proof_token"));

        let mut errors = Errors::new();
        let values = Values::from_body(b"access=provider&proof_cookie=edge/cookie");
        check(&values, PRIVATE, &mut errors);
        assert!(errors.is_empty());
    }

    #[test]
    fn drafts_become_canonical_policies() {
        let values = Values::from_body(
            b"access=provider&provider=cf&provider_rule=r&provider_version=2&proof_token=b,+a,b",
        );
        let policy = read(&values, &Infrastructure::default());
        let Some(Policy::ExternalProvider(policy)) = policy.policy else {
            panic!("the draft names a provider");
        };
        let secrets: Vec<_> = policy
            .client_mechanisms
            .iter()
            .map(|mechanism| mechanism.verification_secret_ref.as_str())
            .collect();
        assert_eq!(secrets, ["a", "b"]);
    }
}
