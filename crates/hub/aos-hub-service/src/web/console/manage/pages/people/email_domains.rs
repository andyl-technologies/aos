//! Email domains: proof that addresses belong to the organization.
//!
//! A verified domain is what connects an email address typed at sign-in with
//! the organization's identity provider.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::organization::shared::taken;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const VERIFIED: &str = "verified";

/// Version that asks the service to require a new claim.
const ABSENT: &str = "absent";

/// Lists the organization's email domains.
pub(super) async fn list(cx: &Cx) -> Result<Vec<pb::OrganizationDomain>, PageError> {
    let organization = cx.org_slug()?;
    Ok(collect(|page_token| async move {
        cx.svc
            .list_organization_domains(
                cx.auth(),
                pb::ListOrganizationDomainsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.domains, page.next_page_token))
    })
    .await?)
}

/// Returns whether any domain is ready to route sign-ins.
pub(super) fn any_verified(domains: &[pb::OrganizationDomain]) -> bool {
    domains.iter().any(|domain| domain.state == VERIFIED)
}

/// Renders the domains and what each still needs.
pub(super) fn section(cx: &Cx, domains: &[pb::OrganizationDomain]) -> Html {
    let add = ui::button_secondary("Add domain", &cx.action_href("email-domain-claim"));
    let rows: Vec<_> = domains
        .iter()
        .map(|domain| {
            let link = |key| cx.action_href_with(key, &[("domain", &domain.domain)]);
            let verified = domain.state == VERIFIED;
            vec![
                html! { (domain.domain) },
                html! {
                    @if verified { (ui::badge(Tone::Good, "Verified")) small { (ui::time(domain.verified_at)) } }
                    @else { (ui::badge(Tone::Warn, "Unverified")) }
                },
                html! {
                    @if !verified {
                        a href=(link("email-domain-verify")) aria-label=(format!("Verify {}", domain.domain)) { "Verify" }
                        " "
                    }
                    a href=(link("email-domain-rotate")) aria-label=(format!("Rotate DNS record for {}", domain.domain)) { "Rotate record" }
                    " "
                    a href=(link("email-domain-release")) aria-label=(format!("Remove {}", domain.domain)) { "Remove" }
                },
            ]
        })
        .collect();
    ui::section_with(
        "Email domains",
        html! { @if !rows.is_empty() { (add) } },
        ui::table(
            "Email domains",
            &["Domain", "Status", "Actions"],
            &rows,
            ui::empty("No email domains", Some(add.clone())),
        ),
    )
}

/// Shows the DNS record that proves ownership.
fn record(domain: &pb::OrganizationDomain) -> Html {
    html! {
        (ui::facts(&[
            ("Type", html! { "TXT" }),
            ("Host", html! { (ui::copyable(&domain.domain)) }),
            ("Value", html! { (ui::copyable(&domain.txt_challenge)) }),
        ]))
        p.dim { "Keep existing TXT records. Propagation may take up to an hour." }
    }
}

async fn load(cx: &Cx, values: &Values) -> Result<pb::OrganizationDomain, PageError> {
    let name = values.get("domain");
    list(cx)
        .await?
        .into_iter()
        .find(|domain| domain.domain == name)
        .ok_or(PageError::NotFound)
}

/// Requests a new challenge, for a new domain or an existing claim.
async fn plan_claim(
    cx: &Cx,
    domain: &str,
    version: &str,
    key: &str,
) -> Result<pb::TopologyPlanResponse, ActionError> {
    cx.svc
        .plan_claim_organization_domain(
            cx.auth(),
            pb::PlanClaimOrganizationDomainRequest {
                org_slug: cx.org_slug()?.to_string(),
                domain: domain.to_string(),
                expected_resource_version: version.to_string(),
                idempotency_key: key.to_string(),
            },
        )
        .await
        .map_err(|error| {
            taken(
                error,
                "domain",
                "Already claimed by another organization. Contact the Hub operator if you own it.",
            )
        })
}

async fn apply_claim(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    let domain = cx
        .svc
        .apply_claim_organization_domain(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await?
        .domain
        .ok_or_else(|| RpcError::Unavailable("the Hub omitted the domain".into()))?;
    let verify = cx.action_href_with("email-domain-verify", &[("domain", &domain.domain)]);
    Ok(Receipt::done(message, cx.page_href("sso"))
        .page(ui::section("DNS TXT record", record(&domain)))
        .link("Verify record", verify))
}

/// Claims a domain and shows the record that proves ownership.
pub(super) struct ClaimDomain;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ClaimDomain {
    fn meta(&self) -> Meta {
        Meta {
            key: "email-domain-claim",
            permission: "iam.admin",
            // Nothing takes effect until the domain is verified.
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new("Add domain", cx.page_href("sso"))
            .field(
                Field::text("domain", "Domain")
                    .hint("Exact domain match; list subdomains separately.")
                    .placeholder("example.com")
                    .required()
                    .rule(Rule::Hostname),
            )
            .submit("Get DNS record"))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let name = values.get("domain").to_lowercase();
        let known = list(cx).await?.iter().any(|domain| domain.domain == name);
        Ok(known
            .then(|| {
                (
                    "domain".to_string(),
                    "Domain already added. Verify it from SSO.".to_string(),
                )
            })
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("domain").to_lowercase();
        let response = plan_claim(cx, &name, ABSENT, key).await?;
        let mut review = Review::planned(response, format!("add domain {name}."))?
            .change(Change::add("Domain", &name));
        // The outcome page asks for exactly the step this warning describes.
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_claim(cx, confirmed, "Domain added").await
    }
}

/// Replaces a domain's DNS record, which also withdraws its verification.
pub(super) struct RotateChallenge;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RotateChallenge {
    fn meta(&self) -> Meta {
        Meta {
            key: "email-domain-rotate",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let domain = load(cx, values).await?;
        let status = if domain.state == VERIFIED {
            "Verified"
        } else {
            "Unverified"
        };
        Ok(Form::new("Rotate DNS record", cx.page_href("sso")).step(
            Step::new("")
                .aside(ui::facts(&[
                    ("Domain", html! { (domain.domain) }),
                    ("Status", html! { (status) }),
                ]))
                .field(Field::hidden("domain", domain.domain))
                .field(Field::hidden("version", domain.resource_version)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let domain = load(cx, values).await?;
        let response = plan_claim(cx, &domain.domain, values.get("version"), key).await?;
        let mut review = Review::planned(
            response,
            format!("rotate DNS record for {}.", domain.domain),
        )?
        .consequence("Invalidates the current TXT challenge.")
        .confirm("Rotate record");
        review.warnings.clear();
        if domain.state == VERIFIED {
            review = review.warning(
                "Removes verified status until the new TXT record is verified; SSO routing pauses for this domain.",
            );
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_claim(cx, confirmed, "DNS record rotated").await
    }
}

/// Looks the record up and marks the domain as verified.
pub(super) struct VerifyDomain;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for VerifyDomain {
    fn meta(&self) -> Meta {
        Meta {
            key: "email-domain-verify",
            permission: "iam.admin",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let domain = load(cx, values).await?;
        let notice = if domain.state == VERIFIED {
            Some(ui::note(Tone::Good, "Already verified", html! {}))
        } else if super::sso::provider(cx)
            .await?
            .is_some_and(|provider| provider.enforce_sso)
        {
            // Verifying is what makes a requirement set earlier take effect.
            Some(ui::note(
                Tone::Warn,
                "Verifying a domain while SSO is required forces SSO immediately.",
                html! {},
            ))
        } else {
            None
        };
        let step = Step::new("")
            .aside(html! {
                @if let Some(notice) = notice { (notice) }
                (record(&domain))
            })
            .field(Field::hidden("domain", &domain.domain))
            .field(Field::hidden("version", domain.resource_version));
        Ok(
            Form::new(format!("Verify {}", domain.domain), cx.page_href("sso"))
                .step(step)
                .submit("Verify DNS record"),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("domain");
        let response = cx
            .svc
            .plan_verify_organization_domain(
                cx.auth(),
                pb::PlanVerifyOrganizationDomainRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    domain: name.to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Review::planned(response, format!("verify {name}."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_verify_organization_domain(
                cx.auth(),
                confirm!(confirmed, ApplyTopologyPlanRequest),
            )
            .await?;
        Ok(Receipt::done("Domain verified", cx.page_href("sso")))
    }
}

/// Gives up a domain.
pub(super) struct ReleaseDomain;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ReleaseDomain {
    fn meta(&self) -> Meta {
        Meta {
            key: "email-domain-release",
            permission: "iam.admin",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let domain = load(cx, values).await?;
        let status = if domain.state == VERIFIED {
            "Verified"
        } else {
            "Unverified"
        };
        Ok(Form::new("Remove domain", cx.page_href("sso")).step(
            Step::new("")
                .aside(ui::facts(&[
                    ("Domain", html! { (domain.domain) }),
                    ("Status", html! { (status) }),
                ]))
                .field(Field::hidden("domain", domain.domain))
                .field(Field::hidden("version", domain.resource_version)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let domain = load(cx, values).await?;
        let response = cx
            .svc
            .plan_release_organization_domain(
                cx.auth(),
                pb::PlanReleaseOrganizationDomainRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    domain: domain.domain.clone(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, format!("remove domain {}.", domain.domain))?
            .change(Change::remove("Domain", &domain.domain))
            .consequence("Releases domain for other organizations to claim.")
            .consequence("Existing accounts and roles remain.")
            .confirm("Remove domain");
        review.warnings.clear();
        if domain.state == VERIFIED {
            review = review.warning(format!(
                "Stops SSO routing and enforcement for {} addresses.",
                domain.domain
            ));
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_release_organization_domain(
                cx.auth(),
                confirm!(confirmed, ApplyTopologyPlanRequest),
            )
            .await?;
        Ok(Receipt::done("Domain removed", cx.page_href("sso")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_domain_does_not_count_as_ready() {
        let domain = |state: &str| pb::OrganizationDomain {
            state: state.into(),
            ..Default::default()
        };
        assert!(!any_verified(&[domain("pending")]));
        assert!(any_verified(&[domain("pending"), domain("verified")]));
    }
}
