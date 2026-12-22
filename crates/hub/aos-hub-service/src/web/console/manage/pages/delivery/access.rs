//! Access policy fields and descriptions for delivery routes.
//!
//! One field set covers all route access modes; [`AccessForm`] selects which
//! modes apply to the current delivery type.

use aos_hub_api as pb;

use super::infra::{Infrastructure, is_open};
use crate::web::console::manage::form::{Choice, Errors, Field, Step};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

use pb::delivery_access_policy::Policy;

/// Provider-checked verification mechanisms: field name, wire kind, label, hint.
const PROOFS: [(&str, &str, &str, &str); 4] = [
    (
        "proof_token",
        "bearer-token",
        "Bearer token refs",
        "Authorization header bearer tokens.",
    ),
    (
        "proof_cookie",
        "signed-cookie",
        "Signed cookie refs",
        "Provider-verified signed cookies.",
    ),
    (
        "proof_header",
        "signed-header",
        "Signed header refs",
        "Provider-verified signed headers.",
    ),
    (
        "proof_certificate",
        "mtls",
        "mTLS CA refs",
        "Client certificate verification authorities.",
    ),
];

/// Controls which route access options a form offers.
#[derive(Clone, Copy, Debug)]
pub(super) struct AccessForm {
    /// Offer Hub authentication (only available for Hub-served routes).
    pub(super) sign_in: bool,
    /// Whether the underlying registry or cache is public.
    pub(super) public: bool,
}

impl AccessForm {
    /// Appends access policy fields to `step`.
    pub(super) fn add(
        self,
        step: Step,
        infrastructure: &Infrastructure,
        current: Option<&pb::DeliveryAccessPolicy>,
    ) -> Step {
        let policy = current.and_then(|current| current.policy.as_ref());
        let selected = policy.map_or_else(|| self.suggested(), kind);
        let step = step.field(
            Field::cards("access", "Access policy", self.kinds())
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
        let mut kinds = vec![Choice::new("public", "Public").about(if self.public {
            "Unauthenticated access."
        } else {
            "Unavailable while visibility is private."
        })];
        if self.sign_in {
            kinds.push(
                Choice::new("sign_in", "Authenticated").about(if self.public {
                    "Requires Hub token even though visibility is public."
                } else {
                    "Hub validates access tokens."
                }),
            );
        }
        kinds.push(
            Choice::new("provider", "Provider auth")
                .about("CDN or storage provider enforces access rules."),
        );
        kinds.push(
            Choice::new("network", "Network policy")
                .about("Restricted to a non-public network policy."),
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
            Field::code("people", "Allowed principals", 3)
                .hint("One per line. Blank allows all authorized principals.")
                .value(current.principals.join("\n"))
                .when("access", &["sign_in"]),
        )
        .field(
            Field::code("clients", "Allowed clients", 2)
                .hint("One per line. Blank allows all clients.")
                .value(current.client_classes.join("\n"))
                .when("access", &["sign_in"]),
        )
        .field(
            Field::switch("anonymous_metadata", "Anonymous metadata")
                .hint("Files still require an access token.")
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
                .placeholder("cloudflare-access")
                .value(&current.provider_kind)
                .required()
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_rule", "Provider rule")
                .hint("Rule name or ID in the provider.")
                .value(&current.resource_id)
                .required()
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_version", "Rule version")
                .hint("Bump after rule changes to re-verify route.")
                .value(if current.revision.is_empty() {
                    "1"
                } else {
                    &current.revision
                })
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
            input = input.help(
                "Secret store reference only—never paste secrets. At least one mechanism required; comma-separated.",
            );
        }
        step = step.field(input);
    }
    step.field(
        Field::code("provider_clients", "Allowed clients", 2)
            .hint("One per line. Blank allows all clients.")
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
        Field::select("private_network", "Network policy", choices)
            .hint("Requires an active non-public network policy.")
            .value(current)
            .required()
            .when("access", &["network"]),
    )
}

/// Returns the form value for an access policy.
fn kind(policy: &Policy) -> &'static str {
    match policy {
        Policy::Public(_) => "public",
        Policy::HubAuth(_) => "sign_in",
        Policy::ExternalProvider(_) => "provider",
        Policy::PrivateNetwork(_) => "network",
    }
}

/// Summarizes an access policy, resolving an omitted policy to the surface's
/// effective default (`Public` or `Authenticated`).
pub(super) fn describe(
    policy: Option<&pb::DeliveryAccessPolicy>,
    infrastructure: Option<&Infrastructure>,
    public_default: bool,
) -> String {
    match policy.and_then(|policy| policy.policy.as_ref()) {
        Some(Policy::Public(_)) => "Public".to_string(),
        Some(Policy::HubAuth(policy)) => {
            let mut text = if policy.principals.is_empty() {
                "Authenticated".to_string()
            } else {
                format!("Authenticated ({})", policy.principals.join(", "))
            };
            if !policy.client_classes.is_empty() {
                text.push_str(&format!("; clients: {}", policy.client_classes.join(", ")));
            }
            if policy.allow_anonymous_metadata {
                text.push_str("; anonymous metadata");
            }
            text
        }
        Some(Policy::ExternalProvider(policy)) => format!(
            "Provider: {} ({} v{})",
            policy.provider_kind, policy.resource_id, policy.revision
        ),
        Some(Policy::PrivateNetwork(policy)) => infrastructure
            .and_then(|infrastructure| infrastructure.network(&policy.boundary_id))
            .map_or_else(
                || "Network policy".to_string(),
                |network| format!("Network: {}", network.name),
            ),
        None => {
            if public_default {
                "Public".to_string()
            } else {
                "Authenticated".to_string()
            }
        }
    }
}

/// Checks relationships between access policy fields.
pub(super) fn check(values: &Values, form: AccessForm, errors: &mut Errors) {
    if values.get("access") == "public" && !form.public {
        errors.entry("access".into()).or_insert_with(|| {
            "Public routes require public visibility. Change visibility or select another access policy."
                .into()
        });
    }
    let has_proof = PROOFS
        .iter()
        .any(|(field, ..)| !values.get(field).is_empty());
    if values.get("access") == "provider" && !has_proof {
        errors.insert(
            PROOFS[0].0.into(),
            "At least one verification secret reference is required.".into(),
        );
    }
}

/// Builds a route access policy from submitted form values.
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

    #[test]
    fn omitted_policy_resolves_to_surface_default() {
        assert_eq!(describe(None, None, true), "Public");
        assert_eq!(describe(None, None, false), "Authenticated");
    }
}
