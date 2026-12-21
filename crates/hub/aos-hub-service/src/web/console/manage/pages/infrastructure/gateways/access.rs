//! Who may download through a gateway.
//!
//! A gateway bypasses the Hub, so the Hub can't check who is asking. Access is
//! open, limited to a network, or checked by the service in front of storage.

use aos_hub_api as pb;

use super::super::boundaries::kind_label;
use super::super::estate::Estate;
use crate::web::console::manage::form::{Choice, Field, Rule, Step};
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::values::Values;

/// Ways a client can prove itself: wire name, field name, and label.
const MECHANISMS: &[(&str, &str, &str)] = &[
    ("bearer-token", "bearer", "a token in the request"),
    ("signed-cookie", "cookie", "a signed cookie"),
    ("signed-header", "header", "a signed header"),
    ("mtls", "mtls", "a client certificate"),
];

/// Splits a combined `ID#version` choice.
pub(super) fn split_version(value: &str) -> Option<(&str, i64)> {
    let (id, version) = value.rsplit_once('#')?;
    let version = version.parse().ok().filter(|version| *version > 0)?;
    (!id.is_empty()).then_some((id, version))
}

/// Builds the step that asks who may download.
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
        // Gateways can't hold this one, so nothing is preselected.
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
    // An earlier version of the rules stays valid until it's withdrawn, so
    // editing something else must not silently replace it.
    if network.boundary_revision > 0
        && !networks.iter().any(|choice| choice.value == chosen_network)
    {
        networks.push(Choice::new(
            &chosen_network,
            format!(
                "{}, version {} used now",
                estate.policy_name(&network.boundary_id),
                network.boundary_revision
            ),
        ));
    }

    let mut modes = vec![
        Choice::new("public", "Anyone")
            .about("Right for public downloads. Anyone who can reach the address can download."),
    ];
    if !networks.is_empty() {
        modes.push(
            Choice::new("network", "Anyone on a private network")
                .about("Being inside the network is enough, such as an office or VPN."),
        );
    }
    modes.push(
        Choice::new("provider", "People your CDN or proxy lets in").about(
            "The service in front of storage checks each download, such as with signed links.",
        ),
    );

    let step = Step::new("Who can download")
        .about("Downloads through a gateway skip the Hub, so the Hub's own permissions don't apply to them.")
        .field(
            Field::cards("access", "Who can download?", modes)
                .value(mode)
                .required(),
        );
    let step = if networks.is_empty() {
        step
    } else {
        step.field(
            Field::select("network", "Private network", networks)
                .value(chosen_network)
                .required()
                .when("access", &["network"]),
        )
    };
    let step = step
        .field(
            Field::text("provider", "Which service checks access?")
                .hint("A short name, like cloudflare-access or cloudfront.")
                .value(external.provider_kind)
                .required()
                .rule(Rule::MaxLength(128))
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_resource", "ID of the rule there")
                .hint("How that service identifies the application or rule that protects these files.")
                .value(external.resource_id)
                .required()
                .rule(Rule::MaxLength(512))
                .when("access", &["provider"]),
        )
        .field(
            Field::text("provider_revision", "Version of that rule")
                .hint("Update this when the rule changes, so the Hub knows which one applies.")
                .placeholder("v1")
                .value(external.revision)
                .required()
                .rule(Rule::MaxLength(512))
                .when("access", &["provider"]),
        );
    let step = MECHANISMS
        .iter()
        .fold(step, |step, (kind, field, label)| {
            let references: Vec<&str> = external
                .client_mechanisms
                .iter()
                .filter(|mechanism| mechanism.kind == *kind)
                .map(|mechanism| mechanism.verification_secret_ref.as_str())
                .collect();
            step.field(
                Field::area(field, format!("Accept {label}"), 2)
                    .hint("Where the key that checks it is kept in your secret manager, one per line. Leave blank if you don't use this. Never paste the key itself.")
                    .value(references.join("\n"))
                    .when("access", &["provider"]),
            )
        });
    step.field(
        Field::area("classes", "Kinds of clients", 2)
            .hint("Optional. One label per line for what may connect, like ci or browsers.")
            .value(external.client_classes.join("\n"))
            .when("access", &["provider"]),
    )
}

/// Turns the answers into an access policy.
///
/// # Errors
///
/// Returns the field to correct.
pub(super) fn policy(values: &Values) -> Result<pb::DeliveryAccessPolicy, ActionError> {
    use pb::delivery_access_policy::Policy;

    let policy = match values.get("access") {
        "public" => Policy::Public(true),
        "network" => {
            let (boundary_id, boundary_revision) = split_version(values.get("network"))
                .ok_or_else(|| ActionError::field("network", "Choose a private network."))?;
            Policy::PrivateNetwork(pb::PrivateNetworkPolicy {
                boundary_id: boundary_id.to_string(),
                boundary_revision,
            })
        }
        "provider" => Policy::ExternalProvider(provider(values)?),
        _ => return Err(ActionError::field("access", "Choose an option.")),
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
                "This is the key itself. Enter only where it's kept.",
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
            "Fill in at least one way for clients to prove who they are.",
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

/// Describes an access policy in one or two sentences.
pub(super) fn describe(estate: &Estate, policy: Option<&pb::DeliveryAccessPolicy>) -> String {
    use pb::delivery_access_policy::Policy;

    match policy.and_then(|policy| policy.policy.as_ref()) {
        Some(Policy::Public(_)) => "Anyone".to_string(),
        Some(Policy::HubAuth(_)) => "People the Hub lets in".to_string(),
        Some(Policy::PrivateNetwork(network)) => format!(
            "Anyone on {} (rules version {})",
            estate.policy_name(&network.boundary_id),
            network.boundary_revision
        ),
        Some(Policy::ExternalProvider(external)) => {
            let proofs: Vec<String> = external
                .client_mechanisms
                .iter()
                .map(|mechanism| {
                    let label = MECHANISMS
                        .iter()
                        .find(|(kind, ..)| *kind == mechanism.kind)
                        .map_or(mechanism.kind.as_str(), |(_, _, label)| label);
                    format!("{label} (key at {})", mechanism.verification_secret_ref)
                })
                .collect();
            let classes = if external.client_classes.is_empty() {
                String::new()
            } else {
                format!(" For {}.", external.client_classes.join(", "))
            };
            format!(
                "Whoever {} lets in through {} version {}, with {}.{classes}",
                external.provider_kind,
                external.resource_id,
                external.revision,
                proofs.join(" or ")
            )
        }
        None => "Not set".to_string(),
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
        assert!(
            text.contains("a signed cookie (key at vault://b)"),
            "{text}"
        );
        assert!(text.contains("For apt, ci."), "{text}");
    }

    #[test]
    fn answers_for_other_choices_are_ignored() {
        let found = read("access=public&provider=cdn&network=x").unwrap();
        assert_eq!(describe(&Estate::default(), Some(&found)), "Anyone");
        assert!(read("access=").is_err());
    }
}
