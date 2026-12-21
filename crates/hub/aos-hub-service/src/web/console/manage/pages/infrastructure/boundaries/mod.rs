//! Network policies: rules about which networks may reach an address.
//!
//! The service versions the rules. A version is written, confirmed by the
//! network's controller, and only then takes effect, which lets operators
//! change who can connect without an interruption.

mod cidr;
pub(super) mod edit;
pub(super) mod lifecycle;

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::common::{page_of, shared_badge, shared_note, technical, usage};
use super::delete::Delete;
use super::estate::{Estate, Kind, detail_href, policy_name};
use super::grants;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Describes each kind: wire name, label, and when to use it.
pub(super) const KINDS: &[(&str, &str, &str)] = &[
    (
        "source_allowlist",
        "Listed IP addresses",
        "Only computers at addresses you list, such as an office or a build cluster.",
    ),
    (
        "vpn",
        "A VPN",
        "Only devices connected to your company's VPN.",
    ),
    (
        "vpc",
        "A private cloud network",
        "Only machines inside one network at your cloud provider, often called a VPC.",
    ),
    (
        "tunnel",
        "A private tunnel",
        "Only traffic that arrives through a tunnel, such as Cloudflare Tunnel.",
    ),
    (
        "trusted_ingress",
        "A trusted proxy",
        "Only traffic that your own load balancer or access proxy has already checked.",
    ),
];

/// Returns the plain name of a policy kind.
pub(super) fn kind_label(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(key, ..)| *key == kind)
        .map_or("Anyone on the internet", |(_, label, _)| label)
}

/// Lists network policies, or shows one when the query names it.
///
/// # Errors
///
/// Returns not-found for an unknown policy, or a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("id") {
        return detail(cx, &id).await;
    }

    let estate = Estate::load(cx, &[Kind::Policy]).await?;
    let (shown, pager) = page_of(cx, &estate.policies);
    let rows: Vec<Vec<Html>> = shown
        .iter()
        .map(|policy| {
            vec![
                html! {
                    a href=(detail_href(cx, Kind::Policy, &policy.stable_id)) { (policy_name(policy)) }
                    @if policy.kind == "public" { " " (ui::badge(Tone::Quiet, "Built in")) }
                    @else { (shared_badge(&estate, &policy.owner_scope_key)) }
                },
                html! { (kind_label(&policy.kind)) },
                effective(policy),
                usage(&policy.grants),
            ]
        })
        .collect();
    let add = cx
        .allows("network_policy.manage")
        .then(|| ui::button("Add network policy", &cx.action_href("policy-create")));
    // The built-in public policy is always there, so an otherwise empty list
    // still needs to explain what more policies are for.
    let only_built_in = estate.policies.iter().all(|policy| policy.kind == "public");
    let explanation = ui::empty(
        "Everything is open to the internet",
        "That's right for public downloads. Add a policy when only some networks, such as your office or VPN, should be able to connect.",
        add.clone(),
    );
    Ok(Page::new(
        "Network policies",
        html! {
            (ui::filterable("network policies", rows.len(), ui::table("Network policies", &["Name", "Who can connect", "In effect", "Used by"], &rows, html! {})))
            (pager)
            @if only_built_in { (explanation) }
        },
    )
    .lead("Rules about which networks can reach an endpoint.")
    .action_if(!only_built_in, html! { @if let Some(add) = add { (add) } }))
}

fn effective(policy: &pb::NetworkPolicy) -> Html {
    if policy.default_revision > 0 {
        html! { (ui::badge(Tone::Good, "Yes")) small { "Version " (policy.default_revision) } }
    } else {
        html! { (ui::badge(Tone::Warn, "Not yet")) small { "No version is active" } }
    }
}

/// Lists every version of a policy's rules, newest first.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn revisions(
    cx: &Cx,
    policy: &str,
) -> Result<Vec<pb::NetworkPolicyRevision>, RpcError> {
    let mut revisions = collect(|page_token| async move {
        cx.svc
            .list_network_policy_revisions(
                cx.auth(),
                pb::ListNetworkPolicyRevisionsRequest {
                    boundary_id: policy.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.revisions, page.next_page_token))
    })
    .await?;
    revisions.sort_by_key(|revision| std::cmp::Reverse(revision.revision));
    Ok(revisions)
}

/// Where a version is in its life.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stage {
    /// Written, but the network hasn't been confirmed to match.
    Unconfirmed,
    /// Confirmed and ready to take effect.
    Ready,
    /// The network was checked and doesn't match.
    Mismatched,
    /// Taking effect while traffic moves.
    Starting,
    /// In effect.
    Active,
    /// Being withdrawn.
    Stopping,
    /// Withdrawn for good.
    Retired,
}

impl Stage {
    /// Classifies a version from its lifecycle and what was observed.
    pub(super) fn of(revision: &pb::NetworkPolicyRevision) -> Self {
        let state = revision
            .lifecycle
            .as_ref()
            .map_or("", |lifecycle| lifecycle.state.as_str());
        let observed = revision
            .observation
            .as_ref()
            .map_or("", |observation| observation.state.as_str());
        match (state, observed) {
            ("active", _) => Self::Active,
            ("activating", _) => Self::Starting,
            ("retiring", _) => Self::Stopping,
            ("retired", _) => Self::Retired,
            (_, "verified") => Self::Ready,
            (_, "failed" | "degraded" | "mismatched") => Self::Mismatched,
            _ => Self::Unconfirmed,
        }
    }

    fn badge(self) -> Html {
        match self {
            Self::Unconfirmed => ui::badge(Tone::Busy, "Waiting for confirmation"),
            Self::Ready => ui::badge(Tone::Good, "Ready to use"),
            Self::Mismatched => ui::badge(Tone::Bad, "Network doesn't match"),
            Self::Starting => ui::badge(Tone::Busy, "Taking effect"),
            Self::Active => ui::badge(Tone::Good, "In effect"),
            Self::Stopping => ui::badge(Tone::Busy, "Being withdrawn"),
            Self::Retired => ui::badge(Tone::Quiet, "Withdrawn"),
        }
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let policy = estate.policy(id).ok_or(PageError::NotFound)?;
    let built_in = policy.kind == "public";
    let owned = estate.owns(&policy.owner_scope_key);
    let manageable = owned && !built_in && cx.allows("network_policy.manage");

    // A shared policy's history belongs to its owner, and the service hides
    // it from everyone else.
    let revisions = match revisions(cx, id).await {
        Ok(revisions) => revisions,
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    let current = revisions
        .iter()
        .find(|revision| revision.revision == policy.default_revision);
    let moving = revisions
        .iter()
        .any(|revision| Stage::of(revision) == Stage::Starting);

    let rows: Vec<Vec<Html>> = revisions
        .iter()
        .map(|revision| version_row(cx, policy, revision, manageable))
        .collect();
    let endpoint_rows: Vec<Vec<Html>> = estate
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.network_policy_id == id)
        .map(|endpoint| {
            let version = endpoint
                .desired
                .as_ref()
                .map_or(0, |desired| desired.boundary_revision);
            vec![
                html! { a href=(detail_href(cx, Kind::Endpoint, &endpoint.stable_id)) { (estate.endpoint_address(endpoint)) } },
                html! { "Version " (version) },
                super::endpoints::health(endpoint),
            ]
        })
        .collect();
    let grants = grants::section(cx, &estate, Kind::Policy, id).await?;
    let technical = technical(
        cx,
        &estate,
        id,
        &policy.owner_scope_key,
        &policy.resource_version,
        (policy.created_at, policy.updated_at),
        vec![
            ("Network identity", identity(policy)),
            ("Fingerprint", ui::hash(&policy.identity_fingerprint)),
        ],
    )
    .await?;

    let revise = manageable.then(|| {
        ui::button_secondary(
            "Change rules",
            &cx.action_href_with("policy-revise", &[("id", id)]),
        )
    });
    let body = html! {
        @if built_in {
            (ui::note(Tone::Quiet, "Built in", html! { p { "Every Hub has this policy. It can't be changed or deleted. Share it with an organization to let it serve downloads to everyone." } }))
        } @else {
            (shared_note(&estate, &policy.owner_scope_key, Kind::Policy))
        }
        @if policy.default_revision == 0 {
            (ui::note(Tone::Warn, "Not in effect yet", html! {
                p { "New endpoints can't use this policy until one version is confirmed and put into effect. The system that runs the network reports to the Hub once the network matches." }
            }))
        }
        (ui::section_with(
            "Rules in effect",
            kind_label(&policy.kind),
            html! { @if let Some(revise) = revise { (revise) } },
            html! {
                @if let Some(current) = current { (rules(current)) }
                @else { p.dim { "No version is in effect." } }
            },
        ))
        @if !built_in && !rows.is_empty() {
            (ui::live("policy-versions", moving, ui::section(
                "Versions",
                "Rules are never edited in place. Each change is a new version that you put into effect when the network is ready.",
                ui::table("Versions", &["Version", "Status", "Rules", "Actions"], &rows, html! {}),
            )))
        }
        (ui::section(
            "Endpoints",
            "Addresses that only these networks can reach.",
            ui::table("Endpoints", &["Address", "Uses", "Status"], &endpoint_rows, html! { p.dim { "No endpoint uses this policy." } }),
        ))
        (grants)
        (technical)
    };
    Ok(Page::new(policy_name(policy), body)
        .lead(format!("{}.", kind_label(&policy.kind)))
        .action_if(
            manageable,
            ui::button_danger(
                "Delete",
                &cx.action_href_with(Delete::key(Kind::Policy), &[("id", id)]),
            ),
        ))
}

fn version_row(
    cx: &Cx,
    policy: &pb::NetworkPolicy,
    revision: &pb::NetworkPolicyRevision,
    manageable: bool,
) -> Vec<Html> {
    let stage = Stage::of(revision);
    let observation = revision.observation.clone().unwrap_or_default();
    let number = revision.revision.to_string();
    let link = |key: &str, label: &str| {
        html! {
            a href=(cx.action_href_with(key, &[("id", &policy.stable_id), ("version", &number)])) {
                (label) span.sr-only { " version " (number) }
            }
        }
    };
    vec![
        html! {
            (revision.revision)
            @if revision.revision == policy.default_revision { " " (ui::badge(Tone::Quiet, "Used for new endpoints")) }
            small { (ui::time(revision.created_at)) }
        },
        html! {
            (stage.badge())
            @if !observation.error.is_empty() { small { (observation.error) } }
            @else if stage != Stage::Unconfirmed && observation.observed_at > 0 { small { "Checked " (ui::time(observation.observed_at)) } }
        },
        html! {
            details { summary { "Show rules" } (rules(revision)) p.dim { "Fingerprint " (ui::hash(&revision.content_digest)) } }
        },
        html! {
            @if manageable {
                @match stage {
                    Stage::Ready => (link("policy-activate", "Put into effect")),
                    Stage::Active => (link("policy-retire", "Withdraw")),
                    Stage::Stopping => (link("policy-retire", "Finish withdrawing")),
                    _ => {}
                }
            }
        },
    ]
}

fn rules(revision: &pb::NetworkPolicyRevision) -> Html {
    use pb::trusted_ingress_configuration::Configuration;

    let spec = revision.spec.clone().unwrap_or_default();
    let ingress = spec
        .trusted_ingress
        .and_then(|ingress| ingress.configuration);
    ui::facts(&[
        (
            "Encryption",
            html! { @if spec.protected_transport_required { "Required all the way" } @else { "Not required" } },
        ),
        (
            "Allowed addresses",
            html! {
                @if spec.source_allowlist_cidrs.is_empty() { "Any address in this network" }
                @else { ul { @for range in &spec.source_allowlist_cidrs { li { code { (range) } } } } }
            },
        ),
        (
            "The proxy proves itself with",
            match ingress {
                Some(Configuration::Mtls(mtls)) => html! {
                    "A client certificate"
                    small { "Signed by " code { (mtls.ca_secret_ref) } }
                    @for name in &mtls.client_sans { small { "Named " code { (name) } } }
                },
                Some(Configuration::SignedAssertion(signed)) => html! {
                    "A signed statement"
                    small { "From " code { (signed.issuer) } " for " code { (signed.audience) } }
                    small { "Checked with " code { (signed.verification_key_secret_ref) } }
                },
                Some(Configuration::None(_)) | None => html! { "Nothing. No proxy is involved" },
            },
        ),
        (
            "Checked from",
            super::common::or_unset(&spec.probe_location_configuration_ref),
        ),
    ])
}

fn identity(policy: &pb::NetworkPolicy) -> Html {
    use pb::network_policy_identity::Identity;

    let resource = |provider: &str, account: &str, id: &str| {
        html! { (provider) small { "Account " code { (account) } } small { code { (id) } } }
    };
    match policy
        .identity
        .as_ref()
        .and_then(|identity| identity.identity.as_ref())
    {
        Some(Identity::Vpn(found) | Identity::Tunnel(found)) => resource(
            &found.provider,
            &found.account_or_tenant,
            &found.resource_id,
        ),
        Some(Identity::ProviderNetwork(found)) => resource(
            &found.provider,
            &found.account_or_tenant,
            &found.resource_id,
        ),
        Some(Identity::TrustedIngress(found)) => resource(
            &found.provider,
            &found.account_or_tenant,
            &found.listener_id,
        ),
        Some(Identity::SourceAllowlistId(id)) => html! { code { (id) } },
        Some(Identity::Public(_)) => html! { "The internet" },
        None => html! { span.dim { "Not available" } },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_is_usable_only_after_the_network_is_confirmed() {
        let revision = |state: &str, observed: &str| pb::NetworkPolicyRevision {
            lifecycle: Some(pb::NetworkPolicyRevisionLifecycle {
                state: state.into(),
                ..Default::default()
            }),
            observation: Some(pb::NetworkPolicyObservation {
                state: observed.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            Stage::of(&revision("staged", "pending")),
            Stage::Unconfirmed
        );
        assert_eq!(Stage::of(&revision("staged", "verified")), Stage::Ready);
        assert_eq!(Stage::of(&revision("staged", "failed")), Stage::Mismatched);
        assert_eq!(Stage::of(&revision("active", "failed")), Stage::Active);
        assert_eq!(Stage::of(&revision("retired", "verified")), Stage::Retired);
    }
}
