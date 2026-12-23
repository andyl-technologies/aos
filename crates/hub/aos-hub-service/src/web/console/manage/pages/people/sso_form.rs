//! Guided setup of an OpenID Connect identity provider.

use std::collections::BTreeMap;

use aos_hub_api as pb;
use aos_hub_model::domain::iam::Role;
use maud::html;

use super::{email_domains, roles, sso};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const DEFAULT_SCOPES: &str = "openid email profile";
const GROUP_LIMIT: usize = 64;

/// The provider addresses that sign-in uses.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Endpoints {
    authorization: String,
    token: String,
    keys: String,
}

/// Reads the stored group mapping, which is a JSON object.
pub(super) fn parse_role_map(json: &str) -> BTreeMap<String, String> {
    serde_json::from_str(json).unwrap_or_default()
}

/// Writes a mapping the way the form shows it, one `group = role` per line.
fn role_lines(map: &BTreeMap<String, String>) -> String {
    map.iter()
        .map(|(group, role)| format!("{group} = {role}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Reads `group = role` lines.
///
/// The last `=` separates the two, because directory groups are often
/// distinguished names that contain `=` themselves.
fn parse_role_lines(lines: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        let number = index + 1;
        let Some((group, role)) = line.rsplit_once('=') else {
            return Err(format!(
                "Line {number} needs a group, an equals sign, and a role, like: Release team = maintainer"
            ));
        };
        let (group, role) = (group.trim(), role.trim().to_lowercase());
        if group.is_empty() {
            return Err(format!(
                "Line {number} has no group before the equals sign."
            ));
        }
        if Role::parse(&role).is_none() {
            return Err(format!(
                "Line {number}: “{role}” isn't a role. Use owner, admin, maintainer, developer, or viewer."
            ));
        }
        if map.insert(group.to_string(), role).is_some() {
            return Err(format!("Line {number} repeats the group “{group}”."));
        }
    }
    if map.len() > GROUP_LIMIT {
        return Err(format!("Map at most {GROUP_LIMIT} groups."));
    }
    Ok(map)
}

/// Reads a provider's discovery document.
fn parse_discovery(document: &[u8], issuer: &str) -> Result<Endpoints, String> {
    let document: serde_json::Value = serde_json::from_slice(document).map_err(|_| {
        "This address didn't return a sign-in configuration. Check it, or enter the addresses yourself."
            .to_string()
    })?;
    let text = |key: &str| document.get(key).and_then(serde_json::Value::as_str);
    // Signed tokens carry the provider's own spelling of the issuer, so even a
    // missing final slash would make every sign-in fail later.
    match text("issuer") {
        Some(found) if found == issuer => {}
        Some(found) => {
            return Err(format!(
                "The provider calls itself {found}. Enter exactly that."
            ));
        }
        None => {
            return Err("The provider's configuration doesn't name its issuer. Enter the addresses yourself.".to_string());
        }
    }
    match (
        text("authorization_endpoint"),
        text("token_endpoint"),
        text("jwks_uri"),
    ) {
        (Some(authorization), Some(token), Some(keys)) => Ok(Endpoints {
            authorization: authorization.to_string(),
            token: token.to_string(),
            keys: keys.to_string(),
        }),
        _ => Err(
            "The provider's configuration is incomplete. Enter the addresses yourself.".to_string(),
        ),
    }
}

/// Finds the provider's addresses, or takes the ones that were entered.
async fn endpoints(cx: &Cx, values: &Values) -> Result<Endpoints, ActionError> {
    if values.get("discovery") == "manual" {
        return Ok(Endpoints {
            authorization: values.get("authorization_endpoint").to_string(),
            token: values.get("token_endpoint").to_string(),
            keys: values.get("jwks_uri").to_string(),
        });
    }
    let issuer = values.get("issuer");
    let address = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    // The client refuses private addresses and bounds time and size.
    let document = cx.deps.http.get(&address).await.map_err(|error| {
        tracing::debug!(error = %format!("{error:#}"), "identity provider discovery failed");
        ActionError::field(
            "issuer",
            "The Hub couldn't read this provider's configuration. Check the address, or enter the addresses yourself.",
        )
    })?;
    parse_discovery(&document, issuer).map_err(|message| ActionError::field("issuer", message))
}

/// Connects an identity provider, or edits the connection.
pub(super) struct ConfigureSso;

fn provider_step(cx: &Cx, current: &pb::IdentityProvider) -> Step {
    let connected = !current.issuer.is_empty();
    Step::new("Provider")
        .aside(html! {
            (ui::note(Tone::Quiet, "Redirect URI", ui::copyable(&sso::redirect_uri(cx))))
        })
        .field(
            Field::text("issuer", "Issuer URL")
                .help("Must match the issuer claim in OIDC discovery and ID tokens exactly.")
                .placeholder("https://login.example.com")
                .value(&current.issuer)
                .required()
                .rule(Rule::HttpsUrl),
        )
        .field(
            Field::cards(
                "discovery",
                "Endpoints",
                vec![
                    Choice::new("automatic", "Automatic discovery")
                        .about("Fetch /.well-known/openid-configuration."),
                    Choice::new("manual", "Manual").about("Enter endpoint URLs directly."),
                ],
            )
            // Editing keeps the stored addresses unless someone asks again.
            .value(if connected { "manual" } else { "automatic" })
            .required(),
        )
        .field(
            Field::text("authorization_endpoint", "Authorization URL")
                .value(&current.authorization_endpoint)
                .required()
                .rule(Rule::HttpsUrl)
                .when("discovery", &["manual"]),
        )
        .field(
            Field::text("token_endpoint", "Token URL")
                .value(&current.token_endpoint)
                .required()
                .rule(Rule::HttpsUrl)
                .when("discovery", &["manual"]),
        )
        .field(
            Field::text("jwks_uri", "JWKS URI")
                .value(&current.jwks_uri)
                .required()
                .rule(Rule::HttpsUrl)
                .when("discovery", &["manual"]),
        )
}

fn application_step(current: &pb::IdentityProvider) -> Step {
    let mut choices = Vec::new();
    if current.client_secret_configured {
        choices.push(Choice::new("keep", "Keep current secret"));
    }
    choices
        .push(Choice::new("replace", "Set client secret").about("Stored encrypted; write-only."));
    choices.push(Choice::new("none", "No client secret").about("Public OIDC clients only."));
    let default = if current.client_secret_configured {
        "keep"
    } else if current.issuer.is_empty() {
        "replace"
    } else {
        "none"
    };
    Step::new("Application")
        .field(
            Field::text("client_id", "Client ID")
                .value(&current.client_id)
                .required()
                .rule(Rule::MaxLength(255)),
        )
        .field(
            Field::cards("secret_mode", "Client secret", choices)
                .value(default)
                .required(),
        )
        .field(
            Field::secret("client_secret", "New client secret")
                .required()
                .when("secret_mode", &["replace"]),
        )
        .field(
            Field::text("scopes", "Scopes")
                .hint("Must include openid; add provider group scope if needed.")
                .value(if current.scopes.is_empty() {
                    DEFAULT_SCOPES
                } else {
                    &current.scopes
                })
                .required(),
        )
}

fn people_step(current: &pb::IdentityProvider) -> Step {
    let roles = ["viewer", "developer", "maintainer", "admin", "owner"]
        .map(|role| Choice::new(role, roles::label(role)).about(roles::about(role)))
        .to_vec();
    let default_role = if current.default_role.is_empty() {
        "viewer"
    } else {
        &current.default_role
    };
    let groups = if current.groups_claim.is_empty() {
        "none"
    } else {
        "mapped"
    };
    Step::new("Roles")
        .aside(ui::note(
            Tone::Warn,
            "Overwrites manual org roles on every SSO login.",
            html! {},
        ))
        .field(
            Field::switch("allow_jit", "Auto-create accounts")
                .hint("Create Hub account on first SSO login.")
                .on(current.issuer.is_empty() || current.allow_jit),
        )
        .field(
            Field::select("default_role", "Default role", roles)
                .hint("Overwrites manual org roles on every SSO login.")
                .value(default_role)
                .required(),
        )
        .field(
            Field::cards(
                "groups",
                "Group mapping",
                vec![
                    Choice::new("none", "Disabled").about("Assign default role to all users."),
                    Choice::new("mapped", "Map groups to roles")
                        .about("Sync role from token groups on each login."),
                ],
            )
            .value(groups)
            .required(),
        )
        .field(
            Field::text("groups_claim", "Groups claim")
                .hint("Token claim name for groups (usually groups).")
                .value(if current.groups_claim.is_empty() {
                    "groups"
                } else {
                    &current.groups_claim
                })
                .required()
                .rule(Rule::MaxLength(128))
                .when("groups", &["mapped"]),
        )
        .field(
            Field::area("role_map", "Role map", 6)
                .hint("One per line: group = role (owner, admin, maintainer, developer, viewer).")
                .help("Highest matching role wins. Group names are case-sensitive.")
                .placeholder("Release team = maintainer\nHub admins = admin")
                .value(role_lines(&parse_role_map(&current.role_map_json)))
                .required()
                .when("groups", &["mapped"]),
        )
}

fn requirement_step(current: &pb::IdentityProvider) -> Step {
    Step::new("Enforcement").field(
        Field::cards(
            "enforce",
            "Enforcement",
            vec![
                Choice::new("optional", "Optional")
                    .about("Allows email link, passkey, or password alongside SSO."),
                Choice::new("required", "Required")
                    .about("Required for verified domains. Owners retain fallback login."),
            ],
        )
        .hint("Verify login while Optional before switching to Required.")
        .value(if current.enforce_sso {
            "required"
        } else {
            "optional"
        })
        .required(),
    )
}

/// Returns the mapping the draft describes, ignoring hidden fields.
fn drafted_roles(values: &Values) -> Result<BTreeMap<String, String>, String> {
    if values.get("groups") == "mapped" {
        parse_role_lines(&values.lines("role_map"))
    } else {
        Ok(BTreeMap::new())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ConfigureSso {
    fn meta(&self) -> Meta {
        Meta {
            key: "sso-configure",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let current = sso::provider(cx).await?;
        let title = if current.is_some() {
            "Edit SSO"
        } else {
            "Configure SSO"
        };
        let version = current.as_ref().map_or_else(
            || "absent".to_string(),
            |provider| provider.resource_version.clone(),
        );
        let current = current.unwrap_or_default();
        Ok(Form::new(title, cx.page_href("sso"))
            .step(provider_step(cx, &current))
            .step(application_step(&current))
            .step(people_step(&current))
            .step(requirement_step(&current).field(Field::hidden("version", version))))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if let Err(problem) = drafted_roles(values) {
            errors.insert("role_map".into(), problem);
        }
        let scopes = values.get("scopes");
        if !scopes.is_empty() && !scopes.split_whitespace().any(|scope| scope == "openid") {
            errors.insert("scopes".into(), "Include openid scope.".into());
        }
        for field in [
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
        ] {
            // Hidden addresses are not sent, so they cannot be wrong.
            if field != "issuer" && values.get("discovery") != "manual" {
                continue;
            }
            let address = values.get(field);
            if address.contains(['?', '#', '@']) {
                errors.insert(
                    field.into(),
                    "Remove query, fragment, and userinfo components.".into(),
                );
            } else if address.starts_with("https://")
                && aos_hub_model::url_guard::is_safe_remote_url(address).is_err()
            {
                errors.insert(
                    field.into(),
                    "URL must be publicly reachable (no private network addresses).".into(),
                );
            }
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = sso::provider(cx).await?;
        let verified = email_domains::any_verified(&email_domains::list(cx).await?);
        let endpoints = endpoints(cx, values).await?;
        let role_map =
            drafted_roles(values).map_err(|problem| ActionError::field("role_map", problem))?;
        let groups_claim = if role_map.is_empty() {
            ""
        } else {
            values.get("groups_claim")
        };
        let secret_mode = values.get("secret_mode");
        let enforce = values.get("enforce") == "required";
        let default_role = values.get("default_role");

        let request = pb::PlanSetIdentityProviderRequest {
            org_slug: cx.org_slug()?.to_string(),
            issuer: values.get("issuer").to_string(),
            authorization_endpoint: endpoints.authorization.clone(),
            token_endpoint: endpoints.token.clone(),
            jwks_uri: endpoints.keys.clone(),
            client_id: values.get("client_id").to_string(),
            client_secret: if secret_mode == "replace" {
                values.raw("client_secret").to_string()
            } else {
                String::new()
            },
            replace_client_secret: secret_mode != "keep",
            scopes: values.get("scopes").to_string(),
            groups_claim: groups_claim.to_string(),
            role_map_json: serde_json::to_string(&role_map).map_err(RpcError::internal)?,
            allow_jit: values.flag("allow_jit"),
            enforce_sso: enforce,
            default_role: default_role.to_string(),
            expected_resource_version: values.get("version").to_string(),
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_set_identity_provider(cx.auth(), request.clone())
            .await?;

        let first_time = current.is_none();
        let before = current.unwrap_or_default();
        let changes = differences(&before, &request, first_time);
        if changes.iter().all(Option::is_none) {
            return Err(ActionError::field("unchanged", "No settings changed."));
        }
        let mut review = Review::planned(
            response,
            if first_time {
                "configure SSO."
            } else {
                "update SSO settings."
            },
        )?
        .changes(changes)
        .confirm(if first_time { "Enable SSO" } else { "Save SSO" });
        // The service only says that sign-in may change; say what changes.
        review.warnings.clear();
        if enforce && verified && !before.enforce_sso {
            review = review.warning(
                "Verify login while Optional before switching to Required. Keep this session open while testing.",
            );
        }
        if enforce && !verified {
            review = review.consequence("Not enforced until an email domain is verified.");
        }
        if matches!(default_role, "owner" | "admin") {
            review = review.warning(format!(
                "Every authenticated SSO user becomes {}. Restrict application access at your IdP.",
                roles::label(default_role)
            ));
        }
        Ok(review
            .consequence(
                "Overwrites manual org roles on every SSO login. Last owner is never demoted.",
            )
            .consequence("Existing browser sessions remain active."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_set_identity_provider(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "SSO saved. Test login in a private window.",
            cx.page_href("sso"),
        ))
    }
}

/// Lists what differs between the stored and the drafted provider.
fn differences(
    before: &pb::IdentityProvider,
    after: &pb::PlanSetIdentityProviderRequest,
    first_time: bool,
) -> Vec<Option<Change>> {
    let compare = |label: &str, old: String, new: String| {
        if first_time {
            (!new.is_empty()).then(|| Change::add(label, new))
        } else {
            Change::update(label, old, new)
        }
    };
    let people = |jit: bool| if jit { "Enabled" } else { "Disabled" }.to_string();
    let requirement = |enforced: bool| if enforced { "Required" } else { "Optional" }.to_string();
    let mapping = |json: &str| role_lines(&parse_role_map(json));

    let secret = match (after.replace_client_secret, after.client_secret.is_empty()) {
        (true, false) => Some(Change::add("Client secret", "Updated")),
        (true, true) if before.client_secret_configured => {
            Some(Change::remove("Client secret", "Configured"))
        }
        _ => None,
    };
    vec![
        compare("Issuer URL", before.issuer.clone(), after.issuer.clone()),
        compare(
            "Authorization URL",
            before.authorization_endpoint.clone(),
            after.authorization_endpoint.clone(),
        ),
        compare(
            "Token URL",
            before.token_endpoint.clone(),
            after.token_endpoint.clone(),
        ),
        compare("JWKS URI", before.jwks_uri.clone(), after.jwks_uri.clone()),
        compare(
            "Client ID",
            before.client_id.clone(),
            after.client_id.clone(),
        ),
        secret,
        compare("Scopes", before.scopes.clone(), after.scopes.clone()),
        compare(
            "Auto-create accounts",
            people(before.allow_jit),
            people(after.allow_jit),
        ),
        compare(
            "Default role",
            roles::label(&before.default_role).to_string(),
            roles::label(&after.default_role).to_string(),
        ),
        compare(
            "Groups claim",
            before.groups_claim.clone(),
            after.groups_claim.clone(),
        ),
        compare(
            "Role map",
            mapping(&before.role_map_json),
            mapping(&after.role_map_json),
        ),
        compare(
            "Enforcement",
            requirement(before.enforce_sso),
            requirement(after.enforce_sso),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(ToString::to_string).collect()
    }

    #[test]
    fn group_lines_round_trip_and_allow_directory_names() {
        let map = parse_role_lines(&lines("cn=release,dc=example = Maintainer\nAdmins=admin"))
            .expect("valid mapping");
        assert_eq!(map["cn=release,dc=example"], "maintainer");
        assert_eq!(parse_role_lines(&lines(&role_lines(&map))), Ok(map));
    }

    #[test]
    fn group_mistakes_name_their_line() {
        for (text, expected) in [
            ("Admins", "Line 1"),
            ("Admins = admin\nOps = boss", "Line 2"),
            ("= admin", "Line 1"),
            ("Ops = admin\nOps = viewer", "Line 2"),
        ] {
            let problem = parse_role_lines(&lines(text)).expect_err(text);
            assert!(problem.starts_with(expected), "{problem}");
        }
    }

    #[test]
    fn a_hidden_mapping_is_dropped() {
        let values = Values::from_body(b"groups=none&role_map=nonsense");
        assert_eq!(drafted_roles(&values), Ok(BTreeMap::new()));
    }

    #[test]
    fn discovery_requires_the_exact_issuer() {
        let document = br#"{
            "issuer": "https://id.example.com/",
            "authorization_endpoint": "https://id.example.com/auth",
            "token_endpoint": "https://id.example.com/token",
            "jwks_uri": "https://id.example.com/keys"
        }"#;
        let found = parse_discovery(document, "https://id.example.com/").expect("matching issuer");
        assert_eq!(found.token, "https://id.example.com/token");

        let problem =
            parse_discovery(document, "https://id.example.com").expect_err("different spelling");
        assert!(problem.contains("https://id.example.com/."));
        assert!(parse_discovery(b"<html>", "https://id.example.com").is_err());
        assert!(
            parse_discovery(br#"{"issuer":"https://a.example"}"#, "https://a.example").is_err()
        );
    }

    #[test]
    fn an_edit_lists_only_what_differs() {
        let before = pb::IdentityProvider {
            issuer: "https://id.example.com".into(),
            client_id: "hub".into(),
            default_role: "viewer".into(),
            role_map_json: "{}".into(),
            client_secret_configured: true,
            ..Default::default()
        };
        let after = pb::PlanSetIdentityProviderRequest {
            issuer: before.issuer.clone(),
            client_id: before.client_id.clone(),
            default_role: "developer".into(),
            role_map_json: "{}".into(),
            ..Default::default()
        };
        let changed = differences(&before, &after, false);
        assert_eq!(changed.iter().flatten().count(), 1);
    }
}
