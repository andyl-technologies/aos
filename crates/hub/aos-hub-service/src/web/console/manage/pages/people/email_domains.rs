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
use crate::web::console::manage::form::{Errors, Field, Form, Rule};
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
                    @else { (ui::badge(Tone::Warn, "Waiting for DNS record")) }
                },
                html! {
                    @if !verified { a href=(link("email-domain-verify")) { "Verify" span.sr-only { " " (domain.domain) } } " " }
                    a href=(link("email-domain-rotate")) { "New record" span.sr-only { " for " (domain.domain) } }
                    " "
                    a href=(link("email-domain-release")) { "Remove" span.sr-only { " " (domain.domain) } }
                },
            ]
        })
        .collect();
    ui::section_with(
        "Email domains",
        "People whose address ends in one of these domains are sent to your identity provider when they sign in.",
        html! { @if !rows.is_empty() { (add) } },
        ui::table(
            "Email domains",
            &["Domain", "Status", "Actions"],
            &rows,
            ui::empty(
                "No email domains yet",
                "Prove that you own your company's domain, such as example.com, so the Hub knows whose sign-in to use.",
                Some(add.clone()),
            ),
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
        p.dim {
            "Some DNS providers write the host as “@”. Keep any TXT records you already have. New records can take up to an hour to become visible."
        }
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
                "Another organization on this Hub already uses this domain. If it's yours, ask the Hub's operator.",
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
        .page(ui::section(
            "Add this record to your DNS",
            "Only someone who controls the domain can do this, which is what makes it proof.",
            record(&domain),
        ))
        .link("I've added it", verify))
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
        Ok(Form::new("Add an email domain", cx.page_href("sso"))
            .intro("You'll get a DNS record to add. Nobody's sign-in changes until you've added it and verified the domain.")
            .field(
                Field::text("domain", "Domain")
                    .hint("The part after the @ in your team's email addresses.")
                    .help("Add only domains your organization controls. Subdomains count separately: add both example.com and eu.example.com if people use both.")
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
                    "You've already added this domain. Verify it from the list.".to_string(),
                )
            })
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("domain").to_lowercase();
        let response = plan_claim(cx, &name, ABSENT, key).await?;
        let mut review = Review::planned(response, format!("add the domain {name}."))?
            .change(Change::add("Email domain", &name));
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
        Ok(Form::new("Get a new DNS record", cx.page_href("sso"))
            .field(Field::hidden("domain", domain.domain))
            .field(Field::hidden("version", domain.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let domain = load(cx, values).await?;
        let response = plan_claim(cx, &domain.domain, values.get("version"), key).await?;
        let mut review = Review::planned(
            response,
            format!("get a new DNS record for {}.", domain.domain),
        )?
        .consequence("The current record stops counting. Replace it with the new one.")
        .confirm("Get new record");
        review.warnings.clear();
        if domain.state == VERIFIED {
            review = review.warning(
                "This domain is verified now. It stops being verified until you add the new record, and people with this address won't be sent to your identity provider meanwhile.",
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
        apply_claim(cx, confirmed, "New DNS record created").await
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
        let mut step = crate::web::console::manage::form::Step::new("")
            .aside(record(&domain))
            .field(Field::hidden("domain", &domain.domain))
            .field(Field::hidden("version", domain.resource_version));
        if domain.state == VERIFIED {
            step =
                step.about("This domain is already verified. You can leave the record in place.");
        } else if super::sso::provider(cx)
            .await?
            .is_some_and(|provider| provider.enforce_sso)
        {
            // Verifying is what makes a requirement set earlier take effect.
            step = step.about("Single sign-on is required. As soon as this domain is verified, people with this address have to use it. Test it first if you haven't.");
        }
        Ok(
            Form::new(format!("Verify {}", domain.domain), cx.page_href("sso"))
                .intro("Add this record at your DNS provider, then check it here.")
                .step(step)
                .submit("Check the record"),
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
        Ok(Form::new("Remove an email domain", cx.page_href("sso"))
            .field(Field::hidden("domain", domain.domain))
            .field(Field::hidden("version", domain.resource_version)))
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
        let mut review = Review::planned(response, format!("remove {}.", domain.domain))?
            .change(Change::remove("Email domain", &domain.domain))
            .consequence("Another organization on this Hub could then claim and verify it.")
            .consequence("Nobody loses their account or role.")
            .confirm("Remove domain");
        review.warnings.clear();
        if domain.state == VERIFIED {
            review = review.warning(format!(
                "People with an address at {} won't be sent to your identity provider any more. If single sign-on is required now, it no longer is for them.",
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
