//! Who may report what is really running in a deployment.
//!
//! A package can declare abilities, which are features a machine turns on. A
//! reporter is an account that tells the Hub which of them are active in one
//! named deployment, so the package's page can show live state.

use aos_hub_api as pb;
use aos_hub_db::db::AbilityDeploymentReporterRecord;
use maud::{Html, html};

use super::assessments;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const DEPLOYMENT_ADVICE: &str =
    "Use letters, numbers, periods, hyphens, and underscores, up to 128 characters.";

/// Shows the reporter form and the lookup for a deployment's latest report.
pub(super) async fn view(cx: &Cx) -> Result<Html, PageError> {
    let deployment = cx.query.get("deployment");
    let reporter = if deployment.is_empty() || !cx.allows("registry.configure") {
        None
    } else {
        Some(load(cx, deployment).await?)
    };
    Ok(html! {
        (ui::section_with(
            "Deployment reporters",
            "A reporter is an account that tells the Hub which package features are active in one deployment, such as “production”. Package pages then show what's really running.",
            html! { @if cx.allows("registry.configure") { (ui::button_secondary("Set a reporter", &cx.action_href("reporter-set"))) } },
            html! { @if let Some(reporter) = reporter { (reporter_facts(cx, deployment, reporter.as_ref())) } },
        ))
        (ui::section("Latest report", "Look up what a deployment last reported for one exact package.", html! {
            @if cx.allows("audit.read") {
                (lookup_form(cx).await?)
                @if !deployment.is_empty() && !cx.query.get("package").is_empty() { (report(cx, deployment).await?) }
            } @else {
                p.dim { "Reading reports needs access to the audit log. Ask an administrator." }
            }
        }))
    })
}

fn reporter_facts(
    cx: &Cx,
    deployment: &str,
    reporter: Option<&AbilityDeploymentReporterRecord>,
) -> Html {
    let Some(reporter) = reporter else {
        return html! { p { "No reporter has been set for " strong { (deployment) } "." } };
    };
    html! {
        (ui::facts(&[
            ("Deployment", html! { (deployment) }),
            ("Reporter", html! { (reporter.principal_ref) }),
            ("Status", if reporter.active { ui::badge(Tone::Good, "Allowed") } else { ui::badge(Tone::Quiet, "Turned off") }),
            ("Reports received", html! { (reporter.current_sequence) }),
        ]))
        p { a href=(cx.action_href_with("reporter-set", &[("deployment", deployment)])) { "Change this reporter" } }
    }
}

async fn lookup_form(cx: &Cx) -> Result<Html, PageError> {
    let commit = match cx.query.get("commit") {
        "" => cx.registry().await?.last_indexed_commit,
        commit => commit.to_string(),
    };
    let fields = [
        (
            "deployment",
            "Deployment",
            "production",
            cx.query.get("deployment"),
        ),
        ("package", "Package", "nginx", cx.query.get("package")),
        ("version", "Version", "1.28.0", cx.query.get("version")),
        (
            "platform",
            "Platform",
            "x86_64-linux",
            cx.query.get("platform"),
        ),
        ("commit", "Registry version", "", commit.as_str()),
    ];
    Ok(html! {
        form.action-form method="get" {
            input type="hidden" name="view" value="deployments";
            @for (name, label, placeholder, value) in fields {
                div.field {
                    label.field-label for=(format!("lookup-{name}")) { (label) }
                    input.input id=(format!("lookup-{name}")) name=(name) value=(value) placeholder=(placeholder) required;
                }
            }
            div.form-actions { button.button.secondary type="submit" { "Look up report" } }
        }
    })
}

async fn report(cx: &Cx, deployment: &str) -> Result<Html, PageError> {
    let result = cx
        .svc
        .get_package_ability_deployment(
            cx.auth(),
            pb::GetPackageAbilityDeploymentRequest {
                registry: cx.registry_slug()?.to_string(),
                deployment: deployment.to_string(),
                registry_commit: cx.query.get("commit").to_string(),
                package: cx.query.get("package").to_string(),
                version: cx.query.get("version").to_string(),
                platform: cx.query.get("platform").to_string(),
            },
        )
        .await;
    let report = match result {
        Ok(report) => report,
        Err(RpcError::NotFound(_)) => {
            return Ok(ui::empty(
                "No current report",
                "Either the package, version, and platform don't match a published build, or the deployment hasn't reported recently.",
                None,
            ));
        }
        Err(RpcError::InvalidArgument(message)) => {
            return Ok(ui::note(
                Tone::Bad,
                "Check what you entered",
                html! { p { (sentence(&message)) } },
            ));
        }
        Err(error) => return Err(error.into()),
    };
    Ok(html! {
        (ui::facts(&[
            ("Reported by", html! { (report.authority) }),
            ("Received", ui::time(report.received_at)),
            ("Valid until", ui::time(report.expires_at)),
        ]))
        pre tabindex="0" { code { (pretty(&report.canonical_json)) } }
    })
}

/// Formats a report for reading, falling back to its exact text.
fn pretty(json: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(json)
        .and_then(|value| serde_json::to_string_pretty(&value))
        .unwrap_or_else(|_| String::from_utf8_lossy(json).into_owned())
}

/// Reads the current reporter. The service has no read method for it, and
/// planning a change requires its version.
async fn load(
    cx: &Cx,
    deployment: &str,
) -> Result<Option<AbilityDeploymentReporterRecord>, PageError> {
    let registry = cx
        .deps
        .db
        .registry_by_slug(cx.registry_slug()?)
        .await
        .map_err(RpcError::internal)?
        .ok_or(PageError::NotFound)?;
    Ok(cx
        .deps
        .db
        .ability_deployment_reporter(registry.id, deployment)
        .await
        .map_err(RpcError::internal)?)
}

fn is_deployment_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// Allows an account to report for a deployment, or turns that off.
pub(super) struct SetReporter;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SetReporter {
    fn meta(&self) -> Meta {
        Meta {
            key: "reporter-set",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let deployment = values.get("deployment");
        let current = if is_deployment_name(deployment) {
            load(cx, deployment).await?
        } else {
            None
        };
        let (kind, reference, enabled) = current.map_or_else(
            || ("service_account".to_string(), String::new(), true),
            |reporter| {
                (
                    reporter.principal_kind,
                    reporter.principal_ref,
                    reporter.active,
                )
            },
        );
        let kinds = vec![
            Choice::new("service_account", "A service account")
                .about("Best for automation. It keeps working when someone leaves."),
            Choice::new("user", "A person").about("Useful while trying things out."),
        ];
        Ok(Form::new(
            "Set a deployment reporter",
            assessments::view_href(cx, "deployments"),
        )
        .intro("Each deployment has one reporter. Setting another one replaces it.")
        .field(
            Field::text("deployment", "Deployment")
                .hint("The name the reporting tool uses, such as production or lab-3.")
                .value(deployment)
                .required(),
        )
        .field(
            Field::switch("enabled", "Accept reports for this deployment")
                .hint("Turn it off to stop trusting the current reporter.")
                .on(enabled),
        )
        .field(
            Field::cards("kind", "Who reports?", kinds)
                .value(&kind)
                .required()
                .when("enabled", &["on"]),
        )
        .field(
            Field::combobox("account", "Service account")
                .hint("Start typing to see accounts in this organization.")
                .value(if kind == "service_account" {
                    reference.clone()
                } else {
                    String::new()
                })
                .required()
                .when("kind", &["service_account"]),
        )
        .field(
            Field::combobox("person", "Person")
                .hint("The email address they sign in with.")
                .value(if kind == "user" {
                    reference
                } else {
                    String::new()
                })
                .required()
                .when("kind", &["user"]),
        ))
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        let query = query.to_lowercase();
        let names = match field {
            "account" => service_accounts(cx).await,
            "person" => people(cx).await,
            _ => Ok(Vec::new()),
        };
        // Suggestions are a convenience: people who may set a reporter but not
        // list members can still type the name.
        Ok(names
            .unwrap_or_default()
            .into_iter()
            .filter(|name| name.to_lowercase().contains(&query))
            .take(20)
            .map(|name| Suggestion {
                value: name.clone(),
                label: name,
                about: String::new(),
            })
            .collect())
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let deployment = values.get("deployment");
        if !deployment.is_empty() && !is_deployment_name(deployment) {
            errors.insert("deployment".into(), DEPLOYMENT_ADVICE.into());
        }
        if values.flag("enabled")
            && values.get("kind") == "service_account"
            && !values.get("account").is_empty()
            && !values.get("account").contains('/')
        {
            errors.insert(
                "account".into(),
                "Include the organization, like acme/deploy-bot.".into(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let deployment = values.get("deployment");
        let current = load(cx, deployment).await?;
        let enabled = values.flag("enabled");
        let (kind, reference) = if enabled {
            let field = if values.get("kind") == "user" {
                "person"
            } else {
                "account"
            };
            (
                values.get("kind").to_string(),
                values.get(field).to_string(),
            )
        } else {
            // The service turns off exactly the reporter that is enrolled.
            let reporter = current.as_ref().filter(|it| it.active).ok_or_else(|| {
                ActionError::field(
                    "enabled",
                    "This deployment has no reporter, so there's nothing to turn off.",
                )
            })?;
            (
                reporter.principal_kind.clone(),
                reporter.principal_ref.clone(),
            )
        };
        if current.as_ref().is_some_and(|reporter| {
            reporter.active == enabled
                && reporter.principal_kind == kind
                && reporter.principal_ref == reference
        }) {
            return Err(ActionError::field(
                "deployment",
                "This is already how it's set up. Change something to continue.",
            ));
        }

        let response = cx
            .svc
            .plan_configure_ability_deployment_reporter(
                cx.auth(),
                pb::PlanConfigureAbilityDeploymentReporterRequest {
                    registry: cx.registry_slug()?.to_string(),
                    deployment: deployment.to_string(),
                    principal_kind: kind,
                    principal_ref: reference.clone(),
                    enabled,
                    expected_resource_version: current
                        .as_ref()
                        .map_or(0, |reporter| reporter.resource_version),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let before = current
            .filter(|reporter| reporter.active)
            .map_or_else(|| "Nobody".to_string(), |reporter| reporter.principal_ref);
        let after = if enabled {
            reference
        } else {
            "Nobody".to_string()
        };
        let mut review = Review::planned(
            response,
            format!("change who reports for the deployment “{deployment}”."),
        )?
        .changes([Change::update("Reporter", before, after)])
        .consequence("The deployment's last report is discarded. Package pages show live state again after the next report.")
        .confirm("Save reporter");
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .configure_ability_deployment_reporter(
                cx.auth(),
                confirm!(confirmed, ApplyTopologyPlanRequest),
            )
            .await?;
        let next = crate::web::console::manage::cx::with_query(
            &cx.page_href("assessments"),
            &[
                ("view", "deployments"),
                ("deployment", values.get("deployment")),
            ],
        );
        Ok(Receipt::done("Reporter saved", next))
    }
}

async fn service_accounts(cx: &Cx) -> Result<Vec<String>, PageError> {
    let organization = cx.org_slug()?;
    let accounts = collect(|page_token| async move {
        cx.svc
            .list_service_accounts(
                cx.auth(),
                pb::ListServiceAccountsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.service_accounts, page.next_page_token))
    })
    .await?;
    Ok(accounts
        .into_iter()
        .map(|account| format!("{}/{}", account.org_slug, account.name))
        .collect())
}

async fn people(cx: &Cx) -> Result<Vec<String>, PageError> {
    let scope = cx.organization().await?.authorization_scope_key;
    let scope = scope.as_str();
    let members = collect(|page_token| async move {
        cx.svc
            .list_memberships(
                cx.auth(),
                pb::ListMembershipsRequest {
                    scope: scope.to_string(),
                    principal_kind: "user".to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.memberships, page.next_page_token))
    })
    .await?;
    Ok(members
        .into_iter()
        .map(|member| member.principal_ref)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_names_match_what_the_service_accepts() {
        assert!(is_deployment_name("lab-3.eu_west"));
        assert!(!is_deployment_name(""));
        assert!(!is_deployment_name("lab 3"));
        assert!(!is_deployment_name(&"a".repeat(129)));
    }

    #[test]
    fn unreadable_reports_are_still_shown() {
        assert!(pretty(br#"{"a":1}"#).contains("\"a\": 1"));
        assert_eq!(pretty(b"not json"), "not json");
    }
}
