//! Network policies: list and detail views.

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

/// Network policy kinds: wire key, label, and concise scope note.
pub(super) const KINDS: &[(&str, &str, &str)] = &[
    ("source_allowlist", "IP allowlist", "Explicit CIDR ranges."),
    ("vpn", "VPN", "Devices connected to a VPN."),
    ("vpc", "Private cloud (VPC)", "Cloud provider VPC or VNet."),
    (
        "tunnel",
        "Private tunnel",
        "Tunnel ingress (e.g. Cloudflare Tunnel).",
    ),
    (
        "trusted_ingress",
        "Trusted proxy",
        "Load balancer or access proxy with verified ingress identity.",
    ),
];

/// Returns the canonical label for a network policy kind.
pub(super) fn kind_label(kind: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(key, ..)| *key == kind)
        .map_or("Public internet", |(_, label, _)| label)
}

/// Lists network policies, or renders one policy when `id` is set.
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
                    @if policy.kind == "public" { " " (ui::badge(Tone::Quiet, "Built-in")) }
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
    let only_built_in = estate.policies.iter().all(|policy| policy.kind == "public");
    Ok(Page::new(
        "Network policies",
        html! {
            (ui::filterable("network policies", rows.len(), ui::table("Network policies", &["Name", "Type", "Active revision", "Used by"], &rows, html! {})))
            (pager)
            @if only_built_in { (ui::empty("No custom network policies", add.clone())) }
        },
    )
    .action_if(!only_built_in, html! { @if let Some(add) = add { (add) } }))
}

fn effective(policy: &pb::NetworkPolicy) -> Html {
    if policy.default_revision > 0 {
        html! { (ui::badge(Tone::Good, "Active")) small { "v" (policy.default_revision) } }
    } else {
        html! { (ui::badge(Tone::Warn, "Inactive")) }
    }
}

/// Lists all revisions of a network policy, newest first.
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

/// Lifecycle stage of a network policy revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stage {
    Unconfirmed,
    Ready,
    Mismatched,
    Starting,
    Active,
    Stopping,
    Retired,
}

impl Stage {
    /// Classifies a revision from its lifecycle and observation state.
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
            Self::Unconfirmed => ui::badge(Tone::Busy, "Unverified"),
            Self::Ready => ui::badge(Tone::Good, "Ready"),
            Self::Mismatched => ui::badge(Tone::Bad, "Failed"),
            Self::Starting => ui::badge(Tone::Busy, "Activating"),
            Self::Active => ui::badge(Tone::Good, "Active"),
            Self::Stopping => ui::badge(Tone::Busy, "Retiring"),
            Self::Retired => ui::badge(Tone::Quiet, "Retired"),
        }
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let policy = estate.policy(id).ok_or(PageError::NotFound)?;
    let built_in = policy.kind == "public";
    let owned = estate.owns(&policy.owner_scope_key);
    let manageable = owned && !built_in && cx.allows("network_policy.manage");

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
                html! { "v" (version) },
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
            ("Identity", identity(policy)),
            ("Identity digest", ui::hash(&policy.identity_fingerprint)),
        ],
    )
    .await?;

    let revise = manageable.then(|| {
        ui::button_secondary(
            "New revision",
            &cx.action_href_with("policy-revise", &[("id", id)]),
        )
    });
    let body = html! {
        @if built_in {
            (ui::note(Tone::Quiet, "Built-in", html! { p { "Immutable instance policy. Share with organizations to allow public endpoints." } }))
        } @else {
            (shared_note(&estate, &policy.owner_scope_key, Kind::Policy))
        }
        @if policy.default_revision == 0 {
            (ui::note(Tone::Warn, "No active revision", html! {
                p { "Verify and activate a revision before attaching endpoints." }
            }))
        }
        (ui::section_with(
            "Active rules",
            html! { @if let Some(revise) = revise { (revise) } },
            html! {
                @if let Some(current) = current { (rules(current)) }
                @else { p.dim { "None." } }
            },
        ))
        @if !built_in && !rows.is_empty() {
            (ui::live("policy-versions", moving, ui::section(
                "Revisions",
                ui::table("Revisions", &["Revision", "Status", "Rules", ""], &rows, html! {}),
            )))
        }
        (ui::section(
            "Endpoints",
            ui::table("Endpoints", &["Endpoint", "Revision", "Status"], &endpoint_rows, html! { p.dim { "No endpoints." } }),
        ))
        (grants)
        (technical)
    };
    Ok(Page::new(policy_name(policy), body)
        .lead(kind_label(&policy.kind))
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
                (label)
            }
        }
    };
    vec![
        html! {
            "v" (revision.revision)
            @if revision.revision == policy.default_revision { " " (ui::badge(Tone::Quiet, "Default")) }
            small { (ui::time(revision.created_at)) }
        },
        html! {
            (stage.badge())
            @if !observation.error.is_empty() { small { (observation.error) } }
            @else if stage != Stage::Unconfirmed && observation.observed_at > 0 { small { (ui::time(observation.observed_at)) } }
        },
        html! {
            details { summary { "Rules" } (rules(revision)) p.dim { (ui::hash(&revision.content_digest)) } }
        },
        html! {
            @if manageable {
                @match stage {
                    Stage::Ready => (link("policy-activate", "Activate")),
                    Stage::Active => (link("policy-retire", "Retire")),
                    Stage::Stopping => (link("policy-retire", "Finish retiring")),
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
            html! { @if spec.protected_transport_required { "Required" } @else { "Optional" } },
        ),
        (
            "Allowed CIDRs",
            html! {
                @if spec.source_allowlist_cidrs.is_empty() { "Any in network" }
                @else { ul { @for range in &spec.source_allowlist_cidrs { li { code { (range) } } } } }
            },
        ),
        (
            "Ingress auth",
            match ingress {
                Some(Configuration::Mtls(mtls)) => html! {
                    "mTLS"
                    small { "CA: " code { (mtls.ca_secret_ref) } }
                    @for name in &mtls.client_sans { small { "SAN: " code { (name) } } }
                },
                Some(Configuration::SignedAssertion(signed)) => html! {
                    "Signed assertion"
                    small { code { (signed.issuer) } " → " code { (signed.audience) } }
                    small { "Key: " code { (signed.verification_key_secret_ref) } }
                },
                Some(Configuration::None(_)) | None => html! { span.dim { "None" } },
            },
        ),
        (
            "Probe location",
            super::common::or_unset(&spec.probe_location_configuration_ref),
        ),
    ])
}

fn identity(policy: &pb::NetworkPolicy) -> Html {
    use pb::network_policy_identity::Identity;

    let resource = |provider: &str, account: &str, id: &str| {
        html! { (provider) small { code { (account) } } small { code { (id) } } }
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
        Some(Identity::Public(_)) => html! { "Public internet" },
        None => html! { span.dim { "Unset" } },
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
