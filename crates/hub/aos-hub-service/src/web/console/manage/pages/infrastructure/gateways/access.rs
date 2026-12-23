//! Gateway access policy fields and formatting.

use aos_hub_api as pb;
use maud::html;

use super::super::boundaries::kind_label;
use super::super::estate::Estate;
use crate::web::console::manage::form::{Choice, Field, Rule, Step};
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const MECHANISMS: &[(&str, &str, &str)] = &[
    ("bearer-token", "bearer", "Bearer token refs"),
    ("signed-cookie", "cookie", "Signed cookie refs"),
    ("signed-header", "header", "Signed header refs"),
    ("mtls", "mtls", "mTLS CA refs"),
];

/// Splits a combined `<id>#<version>` select value.
pub(super) fn split_version(value: &str) -> Option<(&str, i64)> {
    let (id, version) = value.rsplit_once('#')?;
    let version = version.parse().ok().filter(|version| *version > 0)?;
    (!id.is_empty()).then_some((id, version))
}

/// Builds the gateway access policy step.
pub(super) fn step(estate: &Estate, current: Option<&pb::DeliveryAccessPolicy>) -> Step {
    use pb::delivery_access_policy::Policy;

    let mut mode = if current.is_some() { "" } else { "public" };
    let mut network = pb::PrivateNetworkPolicy::default();
    let mut external = pb::ExternalProviderPolicy::default();
    match current.and_then(|current| current.policy.as_ref()) {
        Some(Policy::Public(_)) => mode = "public",
        Some(Policy::PrivateNetwork(found)) => {
            mode = "network";
            network = found.clone();
        }
        Some(Policy::ExternalProvider(found)) => {
            mode = "provider";
            external = found.clone();
        }
        Some(Policy::HubAuth(_)) | None => {}
    }

    let chosen_network = format!("{}#{}", network.boundary_id, network.boundary_revision);
    let mut networks: Vec<Choice> = estate
        .policies
        .iter()
        .filter(|policy| policy.kind != "public" && policy.default_revision > 0)
        .map(|policy| {
            Choice::new(
                format!("{}#{}", policy.stable_id, policy.default_revision),
                super::super::estate::policy_name(policy),
            )
            .about(kind_label(&policy.kind))
        })
        .collect();
    if network.boundary_revision > 0
        && !networks.iter().any(|choice| choice.value == chosen_network)
    {
        networks.push(Choice::new(
            &chosen_network,
            format!(
                "{} (v{} pinned)",
                estate.policy_name(&network.boundary_id),
                network.boundary_revision
            ),
        ));
    }

    let mut modes = vec![Choice::new("public", "Public").about("Unauthenticated access.")];
    if !networks.is_empty() {
        modes.push(
            Choice::new("network", "Network policy")
                .about("Restricted to a non-public network policy."),
        );
    }
    modes.push(
        Choice::new("provider", "Provider auth")
            .about("CDN or proxy enforces access before forwarding."),
    );

    let step = Step::new("Access")
        .aside(ui::note(
            Tone::Warn,
            "Direct storage access",
            html! { p { "Bypasses Hub authentication and permissions." } },
        ))
        .field(
            Field::cards("access", "Access policy", modes)
                .value(mode)
                .required(),
        );
    let step = if networks.is_empty() {
        step
    } else {
        step.field(
            Field::select("network", "Network policy", networks)
                .value(chosen_network)
                .required()
                .when("access", &["network"]),
        )
    };
    let step = step
        .field(
            Field::text("provider", "Provider")
                .placeholder("cloudflare-access")
                .value(external.provider_kind)
                .required()
                .rule(Rule::MaxLength(128))
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_resource", "Provider rule")
                .hint("Rule or application ID in the provider.")
                .value(external.resource_id)
                .required()
                .rule(Rule::MaxLength(512))
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_revision", "Rule version")
                .hint("Bump on rule change to re-verify gateway.")
                .placeholder("v1")
                .value(external.revision)
                .required()
                .rule(Rule::MaxLength(512))
                .when("access", &["provider"]),
        );
    let step = MECHANISMS.iter().fold(step, |step, (kind, field, label)| {
        let references: Vec<&str> = external
            .client_mechanisms
            .iter()
            .filter(|mechanism| mechanism.kind == *kind)
            .map(|mechanism| mechanism.verification_secret_ref.as_str())
            .collect();
        step.field(
            Field::area(field, *label, 2)
                .hint("Secret store references, one per line. Never paste secrets.")
                .value(references.join("\n"))
                .when("access", &["provider"]),
        )
    });
    step.field(
        Field::area("classes", "Allowed clients", 2)
            .hint("One client class per line (e.g. ci, browsers).")
            .value(external.client_classes.join("\n"))
            .when("access", &["provider"]),
    )
}

/// Parses submitted gateway access fields into a [`pb::DeliveryAccessPolicy`].
///
/// # Errors
///
/// Returns field errors for missing or invalid values.
pub(super) fn policy(values: &Values) -> Result<pb::DeliveryAccessPolicy, ActionError> {
    use pb::delivery_access_policy::Policy;

    let policy = match values.get("access") {
        "public" => Policy::Public(true),
        "network" => {
            let (boundary_id, boundary_revision) = split_version(values.get("network"))
                .ok_or_else(|| ActionError::field("network", "Select a network policy."))?;
            Policy::PrivateNetwork(pb::PrivateNetworkPolicy {
                boundary_id: boundary_id.to_string(),
                boundary_revision,
            })
        }
        "provider" => Policy::ExternalProvider(provider(values)?),
        _ => return Err(ActionError::field("access", "Select an access policy.")),
    };
    Ok(pb::DeliveryAccessPolicy {
        policy: Some(policy),
    })
}

fn provider(values: &Values) -> Result<pb::ExternalProviderPolicy, ActionError> {
    let mut client_mechanisms = Vec::new();
    for (kind, field, _) in MECHANISMS {
        if values.raw(field).contains("-----BEGIN") {
            return Err(ActionError::field(
                field,
                "Secret store reference only—never paste keys.",
            ));
        }
        client_mechanisms.extend(values.lines(field).into_iter().map(|reference| {
            pb::ExternalClientMechanism {
                kind: (*kind).to_string(),
                verification_secret_ref: reference,
            }
        }));
    }
    if client_mechanisms.is_empty() {
        return Err(ActionError::field(
            MECHANISMS[0].1,
            "At least one verification secret reference is required.",
        ));
    }
    let mut client_classes = values.lines("classes");
    client_classes.sort();
    client_classes.dedup();
    Ok(pb::ExternalProviderPolicy {
        provider_kind: values.get("provider").to_string(),
        resource_id: values.get("provider_resource").to_string(),
        revision: values.get("provider_revision").to_string(),
        client_mechanisms,
        client_classes,
    })
}

/// Formats a gateway access policy concisely.
pub(super) fn describe(estate: &Estate, policy: Option<&pb::DeliveryAccessPolicy>) -> String {
    use pb::delivery_access_policy::Policy;

    match policy.and_then(|policy| policy.policy.as_ref()) {
        Some(Policy::Public(_)) => "Public".to_string(),
        Some(Policy::HubAuth(_)) => "Authenticated".to_string(),
        Some(Policy::PrivateNetwork(network)) => format!(
            "Network: {} (v{})",
            estate.policy_name(&network.boundary_id),
            network.boundary_revision
        ),
        Some(Policy::ExternalProvider(external)) => {
            let proofs: Vec<String> = external
                .client_mechanisms
                .iter()
                .map(|mechanism| {
                    format!("{} ({})", mechanism.kind, mechanism.verification_secret_ref)
                })
                .collect();
            let classes = if external.client_classes.is_empty() {
                String::new()
            } else {
                format!("; clients: {}", external.client_classes.join(", "))
            };
            format!(
                "Provider: {} ({} {}) [{}]{classes}",
                external.provider_kind,
                external.resource_id,
                external.revision,
                proofs.join(", ")
            )
        }
        None => "Unset".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &str) -> Result<pb::DeliveryAccessPolicy, ActionError> {
        policy(&Values::from_body(body.as_bytes()))
    }

    #[test]
    fn versions_split_from_the_right() {
        assert_eq!(split_version("vpn:a#3"), Some(("vpn:a", 3)));
        assert_eq!(split_version("vpn:a#0"), None);
        assert_eq!(split_version("vpn:a"), None);
    }

    #[test]
    fn an_external_check_needs_a_way_to_prove_identity() {
        let without = read("access=provider&provider=cdn&provider_resource=r&provider_revision=v1");
        assert!(matches!(without, Err(ActionError::Field("bearer", _))));

        let found = read(
            "access=provider&provider=cdn&provider_resource=r&provider_revision=v1&cookie=vault://a%0Avault://b&classes=ci%0Aapt%0Aci",
        )
        .unwrap();
        let text = describe(&Estate::default(), Some(&found));
        assert!(text.contains("signed-cookie (vault://b)"), "{text}");
        assert!(text.contains("clients: apt, ci"), "{text}");
    }

    #[test]
    fn answers_for_other_choices_are_ignored() {
        let found = read("access=public&provider=cdn&network=x").unwrap();
        assert_eq!(describe(&Estate::default(), Some(&found)), "Public");
        assert!(read("access=").is_err());
    }
}
