//! Guided changes to who holds a role: give, change, and remove.
//!
//! They act on the current scope, so the same three changes serve registries,
//! caches, and the instance's own administrators.

use std::collections::BTreeMap;

use aos_hub_api as pb;
use aos_hub_model::domain::Permission;
use aos_hub_ui::ConsoleScope;
use maud::html;

use super::grants::{
    SERVICE_ACCOUNT, USER, human_owners, is_viewer, layers, owning_organization, remaining,
    visible_members,
};
use super::outdated;
use super::roles;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

/// How many organizations to search when suggesting an instance administrator.
const SUGGESTION_ORGANIZATIONS: usize = 10;
/// How many suggestions fit usefully under a field.
const SUGGESTION_LIMIT: usize = 8;

/// Returns to the page that lists the scope's members.
fn home(cx: &Cx) -> String {
    cx.page_href(match cx.route.scope {
        ConsoleScope::Instance => "identity",
        ConsoleScope::Organization { .. } => "members",
        _ => "access",
    })
}

/// Names the current scope inside a sentence.
fn place(cx: &Cx) -> String {
    match &cx.route.scope {
        ConsoleScope::Organization { slug } => format!("the organization {slug}"),
        ConsoleScope::Registry { path } => format!("the registry {path}"),
        ConsoleScope::Cache { path } => format!("the cache {path}"),
        _ => "this Hub".to_string(),
    }
}

/// Says how far a role given at the current scope reaches.
fn reach(cx: &Cx) -> &'static str {
    match cx.route.scope {
        ConsoleScope::Registry { .. } => "This applies to this registry only.",
        ConsoleScope::Cache { .. } => "This applies to this cache only.",
        ConsoleScope::Organization { .. } => {
            "This applies to every project, registry, and cache in the organization."
        }
        _ => "This applies to every organization, registry, and cache on this Hub.",
    }
}

async fn current_role(
    cx: &Cx,
    kind: &str,
    reference: &str,
) -> Result<pb::MembershipResponse, RpcError> {
    cx.svc
        .get_membership(
            cx.auth(),
            pb::GetMembershipRequest {
                principal_kind: kind.to_string(),
                principal_ref: reference.to_string(),
                scope: cx.scope_key().await.map_err(into_rpc)?,
            },
        )
        .await
}

fn into_rpc(error: PageError) -> RpcError {
    match error {
        PageError::Rpc(error) => error,
        PageError::NotFound => RpcError::not_found("resource"),
        PageError::Denied(permission) => {
            RpcError::PermissionDenied(format!("{permission} is required"))
        }
    }
}

/// Plans a role; an empty role removes the direct grant.
async fn plan_role(
    cx: &Cx,
    current: &pb::MembershipResponse,
    role: &str,
    key: &str,
) -> Result<pb::TopologyPlanResponse, RpcError> {
    cx.svc
        .plan_set_membership(
            cx.auth(),
            pb::PlanSetMembershipRequest {
                principal_kind: current.principal_kind.clone(),
                principal_ref: current.principal_ref.clone(),
                scope: current.scope.clone(),
                role: role.to_string(),
                expected_resource_version: current.resource_version.clone(),
                idempotency_key: key.to_string(),
            },
        )
        .await
}

async fn apply_role(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    cx.svc
        .apply_set_membership(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await
        .map_err(outdated)?;
    Ok(Receipt::done(message, home(cx)))
}

/// Adds the cautions that apply when someone loses a role or part of it.
async fn guard_reduction(
    cx: &Cx,
    mut review: Review,
    current: &pb::MembershipResponse,
    new_role: &str,
) -> Result<Review, ActionError> {
    let layers = layers(cx).await?;
    let kind = current.principal_kind.as_str();
    let who = current.principal_ref.as_str();

    let owners = layers
        .first()
        .and_then(|layer| layer.members.as_deref())
        .map_or(0, human_owners);
    if kind == USER && current.role == "owner" && new_role != "owner" && owners <= 1 {
        review = review.blocker(format!(
            "the only owner of {} is {who}. Make someone else an owner first",
            place(cx)
        ));
    }

    let kept = remaining(&layers, kind, who);
    for (layer, role) in &kept {
        review = review.consequence(format!(
            "They keep the {} role through {}.",
            roles::label(role),
            layer.name
        ));
    }

    let still_has = |permission| {
        roles::includes(new_role, permission)
            || kept
                .iter()
                .any(|(_, role)| roles::includes(role, permission))
    };
    if !is_viewer(cx, kind, who) {
        return Ok(review);
    }
    if matches!(cx.route.scope, ConsoleScope::Instance) && !still_has(Permission::IamAdmin) {
        review = review.warning(
            "this is your own access: afterwards you can't open or change the settings of this Hub",
        );
    }
    if !still_has(Permission::MembersManage) {
        review = review.warning(format!(
            "this is your own access: afterwards you can't manage access to {} or undo this yourself",
            place(cx)
        ));
    }
    Ok(review)
}

/// Gives someone a role.
pub(super) struct GiveAccess;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for GiveAccess {
    fn meta(&self) -> Meta {
        Meta {
            key: "access-grant",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let accounts = service_accounts(cx).await?;
        let mut kinds =
            vec![Choice::new(USER, "A person").about("Someone with an account on this Hub.")];
        if !accounts.is_empty() {
            kinds.push(
                Choice::new(SERVICE_ACCOUNT, "A service account")
                    .about("Shared automation that isn't tied to one person."),
            );
        }

        let mut who = Step::new("Who")
            .about("Choose who needs access.")
            .aside(html! {
                @if cx.allows("tokens.self") {
                    p.dim {
                        "Setting up CI or a machine? It needs a token rather than a role. "
                        a href=(cx.action_href("token-create")) { "Create a token" } "."
                    }
                }
            });
        // With only one kind available, asking would be noise.
        who = if accounts.is_empty() {
            who.field(Field::hidden("kind", USER))
        } else {
            who.field(
                Field::cards("kind", "Who needs access?", kinds)
                    .value(USER)
                    .required(),
            )
        };
        who = who.field(
            Field::combobox("person", "Email address")
                .hint("Start typing to see people you work with.")
                .help("The person must have signed in to this Hub at least once. To bring in someone new, invite them from the organization's Members page.")
                .placeholder("name@example.com")
                .required()
                .rule(Rule::Email)
                .when("kind", &[USER]),
        );
        if !accounts.is_empty() {
            who = who.field(
                Field::select("account", "Service account", accounts)
                    .required()
                    .when("kind", &[SERVICE_ACCOUNT]),
            );
        }

        Ok(Form::new("Give access", home(cx))
            .intro(format!(
                "Give someone a role in {}. {}",
                place(cx),
                reach(cx)
            ))
            .step(who)
            .step(
                Step::new("Role")
                    .about("Start with the least they need. You can change it at any time.")
                    .aside(roles::comparison())
                    .field(
                        Field::cards(
                            "role",
                            "What should they be able to do?",
                            roles::choices(cx),
                        )
                        .hint("You can give only roles whose permissions you hold yourself.")
                        .required(),
                    ),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let (kind, who, field) = subject(values);
        // Wait for a plausible address: this runs while someone is typing.
        if who.is_empty() || (kind == USER && !plausible_email(&who)) {
            return Ok(Errors::new());
        }
        let message = match current_role(cx, kind, &who).await {
            Ok(current) if current.role.is_empty() => return Ok(Errors::new()),
            Ok(current) => format!(
                "They already have the {} role here. Change it from the list instead.",
                roles::label(&current.role)
            ),
            Err(RpcError::NotFound(_)) => {
                "Nobody with this email has an account yet. Invite them from the organization's Members page."
                    .to_string()
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Errors::from([(field.to_string(), message)]))
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "person" {
            return Ok(Vec::new());
        }
        let layers = layers(cx).await?;
        let mut known = BTreeMap::<String, String>::new();
        for layer in layers.iter().skip(1) {
            let people = layer.members.iter().flatten();
            for member in people.filter(|member| member.principal_kind == USER) {
                known
                    .entry(member.principal_ref.clone())
                    .or_insert_with(|| format!("{} in {}", roles::label(&member.role), layer.name));
            }
        }
        if matches!(cx.route.scope, ConsoleScope::Instance) {
            suggest_from_organizations(cx, &mut known).await?;
        }
        // Someone with a direct role is changed, not added.
        for member in layers
            .first()
            .iter()
            .flat_map(|layer| layer.members.iter().flatten())
        {
            known.remove(&member.principal_ref);
        }

        let query = query.to_lowercase();
        Ok(known
            .into_iter()
            .filter(|(email, _)| email.to_lowercase().contains(&query))
            .take(SUGGESTION_LIMIT)
            .map(|(email, about)| Suggestion {
                value: email.clone(),
                label: email,
                about,
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (kind, who, _) = subject(values);
        let role = values.get("role");
        let current = current_role(cx, kind, &who).await?;
        if !current.role.is_empty() {
            return Err(ActionError::field(
                if kind == USER { "person" } else { "account" },
                "They already have a role here. Change it from the list instead.",
            ));
        }
        let response = plan_role(cx, &current, role, key).await?;

        let mut review = Review::planned(
            response,
            format!(
                "give {who} the {} role in {}.",
                roles::label(role),
                place(cx)
            ),
        )?
        .change(Change::add("Role", roles::label(role)))
        .change(Change::add("Can", roles::abilities(role).join("\n")))
        .consequence(format!("It takes effect immediately. {}", reach(cx)))
        .confirm("Give access");
        for (layer, held) in remaining(&layers(cx).await?, kind, &who) {
            review = review.consequence(format!(
                "They already have the {} role through {}, so this may add nothing new today.",
                roles::label(held),
                layer.name
            ));
        }
        if role == "owner" {
            review = review.warning("an owner can remove other owners, including you");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_role(cx, confirmed, "Access given").await
    }
}

/// Reads who the grant form is about, and which field named them.
fn subject(values: &Values) -> (&'static str, String, &'static str) {
    if values.get("kind") == SERVICE_ACCOUNT {
        (
            SERVICE_ACCOUNT,
            values.get("account").to_string(),
            "account",
        )
    } else {
        (USER, values.get("person").to_lowercase(), "person")
    }
}

fn plausible_email(value: &str) -> bool {
    value.split_once('@').is_some_and(|(name, domain)| {
        !name.is_empty() && domain.contains('.') && !domain.ends_with('.')
    })
}

/// Offers the organization's service accounts; the instance has none.
async fn service_accounts(cx: &Cx) -> Result<Vec<Choice>, PageError> {
    let Some(organization) = owning_organization(cx).await? else {
        return Ok(Vec::new());
    };
    let organization = organization.slug.as_str();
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
    .await;
    let accounts = match accounts {
        Ok(accounts) => accounts,
        // Someone may manage one registry without seeing the organization.
        Err(RpcError::PermissionDenied(_)) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    Ok(accounts
        .into_iter()
        .map(|account| {
            Choice::new(
                format!("{}/{}", account.org_slug, account.name),
                account.name,
            )
        })
        .collect())
}

/// Adds members of the first few organizations, since the Hub has no list of
/// everyone with an account.
async fn suggest_from_organizations(
    cx: &Cx,
    known: &mut BTreeMap<String, String>,
) -> Result<(), PageError> {
    let organizations = cx
        .svc
        .list_organizations(
            cx.auth(),
            pb::ListOrganizationsRequest {
                page_size: PAGE_SIZE,
                page_token: String::new(),
            },
        )
        .await?
        .organizations;
    for organization in organizations.iter().take(SUGGESTION_ORGANIZATIONS) {
        let members = visible_members(cx, &organization.authorization_scope_key).await?;
        for member in members
            .into_iter()
            .flatten()
            .filter(|member| member.principal_kind == USER)
        {
            known.entry(member.principal_ref).or_insert_with(|| {
                format!("{} in {}", roles::label(&member.role), organization.slug)
            });
        }
    }
    Ok(())
}

/// Changes the role someone holds directly.
pub(super) struct ChangeAccess;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeAccess {
    fn meta(&self) -> Meta {
        Meta {
            key: "access-change",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (kind, who) = listed_subject(values)?;
        let current = current_role(cx, kind, who).await?;
        Ok(Form::new(format!("Change access for {who}"), home(cx))
            .intro(format!(
                "They have the {} role in {} now. {}",
                roles::label(&current.role),
                place(cx),
                reach(cx)
            ))
            .field(Field::hidden("kind", kind))
            .field(Field::hidden("who", who))
            .field(
                Field::cards("role", "New role", roles::choices(cx))
                    .hint("You can give only roles whose permissions you hold yourself.")
                    .value(current.role)
                    .required(),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (kind, who) = listed_subject(values)?;
        let role = values.get("role");
        let current = current_role(cx, kind, who).await?;
        if current.role == role {
            return Err(ActionError::field(
                "role",
                "This is already their role. Choose another to make a change.",
            ));
        }
        let response = plan_role(cx, &current, role, key).await?;

        let (before, after) = (roles::abilities(&current.role), roles::abilities(role));
        let difference = |from: &[&str], other: &[&str]| {
            from.iter()
                .filter(|ability| !other.contains(ability))
                .copied()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (gained, lost) = (difference(&after, &before), difference(&before, &after));
        let mut review = Review::planned(
            response,
            format!("change what {who} can do in {}.", place(cx)),
        )?
        .changes([
            Change::update("Role", roles::label(&current.role), roles::label(role)),
            (!gained.is_empty()).then(|| Change::add("Can now also", gained)),
            (!lost.is_empty()).then(|| Change::remove("Can no longer", lost)),
        ])
        .consequence("It takes effect immediately, including for tokens they created.")
        .confirm("Change role");
        if role == "owner" {
            review = review.warning("an owner can remove other owners, including you");
        }
        guard_reduction(cx, review, &current, role).await
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_role(cx, confirmed, "Role changed").await
    }
}

/// Removes the role someone holds directly.
pub(super) struct RemoveAccess;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemoveAccess {
    fn meta(&self) -> Meta {
        Meta {
            key: "access-revoke",
            permission: "members.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (kind, who) = listed_subject(values)?;
        Ok(Form::new("Remove access", home(cx))
            .intro(format!(
                "Remove the role {who} holds directly in {}.",
                place(cx)
            ))
            .field(Field::hidden("kind", kind))
            .field(Field::hidden("who", who))
            .submit("Continue"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (kind, who) = listed_subject(values)?;
        let current = current_role(cx, kind, who).await?;
        if current.role.is_empty() {
            return Err(PageError::NotFound.into());
        }
        let response = plan_role(cx, &current, "", key).await?;
        let review = Review::planned(
            response,
            format!("remove the role {who} holds in {}.", place(cx)),
        )?
        .change(Change::remove("Role", roles::label(&current.role)))
        .consequence("It takes effect immediately, including for tokens they created.")
        .consequence("Releases and other content they published stay.")
        .confirm("Remove access");
        let review = if is_viewer(cx, kind, who) {
            review.type_to_confirm(who)
        } else {
            review
        };
        guard_reduction(cx, review, &current, "").await
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_role(cx, confirmed, "Access removed").await
    }
}

/// Reads who a listed row refers to.
fn listed_subject(values: &Values) -> Result<(&'static str, &str), PageError> {
    let kind = match values.get("kind") {
        USER => USER,
        SERVICE_ACCOUNT => SERVICE_ACCOUNT,
        _ => return Err(PageError::NotFound),
    };
    match values.get("who") {
        "" => Err(PageError::NotFound),
        who => Ok((kind, who)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_wait_for_a_plausible_address() {
        assert!(!plausible_email("ada@"));
        assert!(!plausible_email("ada@example."));
        assert!(plausible_email("ada@example.com"));
    }
}
