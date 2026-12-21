//! Who has access to a resource, and why.
//!
//! A role granted higher up also applies below it, so the page walks every
//! scope that covers the resource and shows where each role comes from:
//!
//! ```text
//! Hub ──► organization ──► project ──► registry or cache
//! ```

use std::collections::BTreeMap;

use aos_hub_api as pb;
use aos_hub_ui::ConsoleScope;
use maud::{Html, html};

use super::super::Page;
use super::roles;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::permissions;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

pub(super) const USER: &str = "user";
pub(super) const SERVICE_ACCOUNT: &str = "service_account";

/// One scope whose roles apply to the resource.
pub(super) struct Layer {
    /// Canonical scope key.
    pub(super) scope: String,
    /// How the scope reads after "through", such as "the organization acme".
    pub(super) name: String,
    /// Where its members are managed.
    href: Option<String>,
    /// Its members, or `None` when the viewer may not see them.
    pub(super) members: Option<Vec<pb::MembershipResponse>>,
}

/// Renders the access page of a registry or cache.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let (visibility, noun) = match &cx.route.scope {
        ConsoleScope::Registry { .. } => (cx.registry().await?.visibility, "registry"),
        ConsoleScope::Cache { .. } => (cx.cache().await?.visibility, "cache"),
        _ => return Err(PageError::NotFound),
    };
    let everyone = html! {
        (ui::section_with(
            "Who can view and download",
            "This applies before any of the roles below.",
            html! { @if cx.allows("registry.configure") { (ui::button_secondary("Change visibility", &visibility_href(cx))) } },
            ui::facts(&[("Visible to", html! { (visibility_sentence(&visibility)) })]),
        ))
    };
    let page = Page::new("Access", html! {}).lead(format!(
        "Who can use and manage this {noun}, and where their access comes from."
    ));

    let organization = owning_organization(cx)
        .await?
        .map(|organization| organization.slug)
        .unwrap_or_default();
    if !cx.allows("members.manage") {
        return Ok(Page {
            body: html! {
                (everyone)
                (ui::section("Your access", "Only administrators can see who else has access.", html! {
                    ul { @for verb in cx.permissions() { li { (permissions::label(verb)) } } }
                }))
                (related(cx, noun, &organization))
            },
            ..page
        });
    }

    let layers = layers(cx).await?;
    let give = ui::button("Give access", &cx.action_href("access-grant"));
    let hidden: Vec<&str> = layers
        .iter()
        .filter(|layer| layer.members.is_none())
        .map(|layer| layer.name.as_str())
        .collect();
    let body = html! {
        (everyone)
        (ui::section("People and service accounts", "Roles given higher up also apply here.", html! {
            (holder_table(cx, &layers, noun))
            @if !hidden.is_empty() {
                p.dim { "Others may have access through " (hidden.join(" and ")) ". You don't have permission to see who." }
            }
            (roles::comparison())
        }))
        (related(cx, noun, &organization))
        (identifiers(&layers))
    };
    Ok(Page { body, ..page }.action(give))
}

/// Lists the instance's administrators, for the identity page.
///
/// # Errors
///
/// Returns permission or service failures.
pub(in crate::web::console::manage::pages) async fn administrators(
    cx: &Cx,
) -> Result<Html, PageError> {
    let members = members_at(cx, "instance").await?;
    let owners = human_owners(&members);
    let layer = Layer {
        scope: "instance".to_string(),
        name: "this Hub".to_string(),
        href: None,
        members: Some(members),
    };
    Ok(ui::section_with(
        "Administrators",
        "A role given here applies to every organization, registry, and cache. Owners can also change these settings.",
        ui::button_secondary("Add someone", &cx.action_href("access-grant")),
        html! {
            @if owners == 1 {
                (ui::note(Tone::Warn, "There is only one owner", html! {
                    p { "If they lose access to their account, nobody can manage this Hub. Add a second owner you trust." }
                }))
            }
            (holder_table(cx, std::slice::from_ref(&layer), "Hub"))
            (roles::comparison())
        },
    ))
}

/// Counts the people, not service accounts, who own a scope.
pub(in crate::web::console::manage::pages) fn human_owners(
    members: &[pb::MembershipResponse],
) -> usize {
    members
        .iter()
        .filter(|member| member.principal_kind == USER && member.role == "owner")
        .count()
}

/// Lists every membership held directly at one scope.
///
/// # Errors
///
/// Returns permission or service failures.
pub(in crate::web::console::manage::pages) async fn members_at(
    cx: &Cx,
    scope: &str,
) -> Result<Vec<pb::MembershipResponse>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_memberships(
                cx.auth(),
                pb::ListMembershipsRequest {
                    scope: scope.to_string(),
                    principal_kind: String::new(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.memberships, page.next_page_token))
    })
    .await
}

/// Reads a scope's members, or `None` when the viewer may not see them.
pub(super) async fn visible_members(
    cx: &Cx,
    scope: &str,
) -> Result<Option<Vec<pb::MembershipResponse>>, RpcError> {
    match members_at(cx, scope).await {
        Ok(members) => Ok(Some(members)),
        Err(RpcError::PermissionDenied(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Resolves the scopes covering the current one, nearest first.
pub(super) async fn layers(cx: &Cx) -> Result<Vec<Layer>, PageError> {
    let scope = cx.scope_key().await?;
    let (noun, owner) = match &cx.route.scope {
        ConsoleScope::Registry { .. } => ("this registry", cx.registry().await?.owner_scope_key),
        ConsoleScope::Cache { .. } => ("this cache", cx.cache().await?.owner_scope_key),
        ConsoleScope::Organization { .. } => ("this organization", String::new()),
        _ => ("this Hub", String::new()),
    };
    let mut layers = vec![Layer {
        members: visible_members(cx, &scope).await?,
        scope: scope.clone(),
        name: noun.to_string(),
        href: None,
    }];
    if scope == "instance" {
        return Ok(layers);
    }

    if !owner.is_empty() {
        layers.extend(owning_layers(cx, &owner).await?);
    }
    layers.push(Layer {
        members: visible_members(cx, "instance").await?,
        scope: "instance".to_string(),
        name: "the whole Hub".to_string(),
        href: Some("/-/instance/identity-and-signup".to_string()),
    });
    Ok(layers)
}

/// Resolves the projects and the organization that own a registry or cache.
async fn owning_layers(cx: &Cx, owner: &str) -> Result<Vec<Layer>, PageError> {
    let Some(organization) = owning_organization(cx).await? else {
        return Ok(vec![Layer {
            scope: owner.to_string(),
            name: "the organization that owns it".to_string(),
            href: None,
            members: None,
        }]);
    };

    let slug = &organization.slug;
    let mut layers = Vec::new();
    if owner != organization.authorization_scope_key {
        for project in covering_projects(projects(cx, slug).await?, owner) {
            layers.push(Layer {
                members: visible_members(cx, &project.authorization_scope_key).await?,
                scope: project.authorization_scope_key,
                name: format!("the project {}", project.name),
                href: Some(format!("/-/org/{slug}/projects")),
            });
        }
    }
    layers.push(Layer {
        members: visible_members(cx, &organization.authorization_scope_key).await?,
        name: format!("the organization {slug}"),
        href: Some(format!("/-/org/{slug}/members")),
        scope: organization.authorization_scope_key,
    });

    Ok(layers)
}

/// Finds the organization that owns the current scope.
///
/// Registry addresses start with the organization, but a cache may have an
/// address without one, so its owner has to be looked up. Returns `None` when
/// there is no organization, or the viewer can't see it.
///
/// # Errors
///
/// Returns service failures.
pub(super) async fn owning_organization(cx: &Cx) -> Result<Option<pb::Organization>, PageError> {
    if cx.org_slug().is_ok() {
        // Someone can administer a registry without seeing its organization.
        return match cx.organization().await {
            Ok(organization) => Ok(Some(organization)),
            Err(
                PageError::NotFound
                | PageError::Denied(_)
                | PageError::Rpc(RpcError::PermissionDenied(_)),
            ) => Ok(None),
            Err(error) => Err(error),
        };
    }
    if !matches!(cx.route.scope, ConsoleScope::Cache { .. }) {
        return Ok(None);
    }

    let owner = cx.cache().await?.owner_scope_key;
    let organizations = collect(|page_token| async move {
        cx.svc
            .list_organizations(
                cx.auth(),
                pb::ListOrganizationsRequest {
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.organizations, page.next_page_token))
    })
    .await?;
    if let Some(direct) = organizations
        .iter()
        .find(|organization| organization.authorization_scope_key == owner)
    {
        return Ok(Some(direct.clone()));
    }

    // The owner is a project, and projects are only listed per organization.
    for organization in organizations {
        let owns = projects(cx, &organization.slug)
            .await?
            .iter()
            .any(|project| project.authorization_scope_key == owner);
        if owns {
            return Ok(Some(organization));
        }
    }
    Ok(None)
}

async fn projects(cx: &Cx, org_slug: &str) -> Result<Vec<pb::Project>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_projects(
                cx.auth(),
                pb::ListProjectsRequest {
                    org_slug: org_slug.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.projects, page.next_page_token))
    })
    .await
}

/// Keeps the owning project and the projects containing it, nearest first.
fn covering_projects(projects: Vec<pb::Project>, owner: &str) -> Vec<pb::Project> {
    let Some(path) = projects
        .iter()
        .find(|project| project.authorization_scope_key == owner)
        .map(|project| project.path.clone())
    else {
        return Vec::new();
    };
    let mut covering: Vec<_> = projects
        .into_iter()
        .filter(|project| path == project.path || path.starts_with(&format!("{}/", project.path)))
        .collect();
    covering.sort_by_key(|project| std::cmp::Reverse(project.path.len()));
    covering
}

/// One person or service account, with every role that reaches the resource.
struct Holder<'a> {
    kind: &'a str,
    reference: &'a str,
    /// Layer index and role, nearest first.
    roles: Vec<(usize, &'a str)>,
}

fn holders(layers: &[Layer]) -> Vec<Holder<'_>> {
    let mut found = BTreeMap::<(&str, &str), Vec<(usize, &str)>>::new();
    for (index, layer) in layers.iter().enumerate() {
        for member in layer.members.iter().flatten() {
            found
                .entry((&member.principal_kind, &member.principal_ref))
                .or_default()
                .push((index, &member.role));
        }
    }
    let mut holders: Vec<_> = found
        .into_iter()
        .map(|((kind, reference), roles)| Holder {
            kind,
            reference,
            roles,
        })
        .collect();
    // People come first, then automation.
    holders.sort_by_key(|holder| (holder.kind != USER, holder.reference));
    holders
}

fn holder_table(cx: &Cx, layers: &[Layer], noun: &str) -> Html {
    let holders = holders(layers);
    let rows: Vec<Vec<Html>> = holders
        .iter()
        .map(|holder| {
            let direct = holder.roles.iter().find(|(index, _)| *index == 0);
            vec![
                html! {
                    (holder.reference)
                    @if is_viewer(cx, holder.kind, holder.reference) { " " span.dim { "(you)" } }
                    @if holder.kind == SERVICE_ACCOUNT { small { "Service account" } }
                },
                html! {
                    @for (_, role) in &holder.roles { div { (roles::label(role)) } }
                },
                html! {
                    @for (index, _) in &holder.roles {
                        div {
                            @if *index == 0 { "Given directly" } @else { (inherited(&layers[*index])) }
                        }
                    }
                },
                html! {
                    @if let Some((_, role)) = direct {
                        @let subject = [("kind", holder.kind), ("who", holder.reference), ("role", *role)];
                        a href=(cx.action_href_with("access-change", &subject)) { "Change" span.sr-only { " access for " (holder.reference) } }
                        " "
                        a href=(cx.action_href_with("access-revoke", &subject[..2])) { "Remove" span.sr-only { " " (holder.reference) } }
                    } @else { span.dim { "Managed where it was given" } }
                },
            ]
        })
        .collect();
    ui::filterable(
        "people and accounts",
        rows.len(),
        ui::table(
            "Who has access",
            &["Who", "Role", "Why", "Actions"],
            &rows,
            ui::empty(
                "Nobody has been given a role yet",
                &format!("Give someone a role to let them help run this {noun}."),
                Some(ui::button("Give access", &cx.action_href("access-grant"))),
            ),
        ),
    )
}

fn inherited(layer: &Layer) -> Html {
    html! {
        "Through "
        @if let Some(href) = &layer.href { a href=(href) { (layer.name) } } @else { (layer.name) }
    }
}

pub(super) fn is_viewer(cx: &Cx, kind: &str, reference: &str) -> bool {
    kind == USER && reference.eq_ignore_ascii_case(&cx.email)
}

fn visibility_href(cx: &Cx) -> String {
    match cx.route.scope {
        ConsoleScope::Registry { .. } => cx.action_href("visibility"),
        // A cache's visibility is edited from its overview.
        _ => cx.route.base_path.clone(),
    }
}

fn visibility_sentence(visibility: &str) -> &str {
    match visibility {
        "public" => "Everyone, without signing in",
        "internal" => "Every member of the organization",
        "private" => "Only the people, service accounts, and tokens given access",
        other => other,
    }
}

/// Links to the other places that decide who can act on the resource.
fn related(cx: &Cx, noun: &str, organization: &str) -> Html {
    ui::section(
        "Other ways in",
        "Tokens and signing keys are managed separately.",
        html! {
            ul {
                @if cx.allows("tokens.self") || cx.allows("tokens.manage") {
                    li { a href=(cx.page_href("tokens")) { "Access tokens" } " let command-line tools and CI use this " (noun) "." }
                }
                @if cx.allows("keys.manage") {
                    li { a href=(cx.page_href("signing")) { "Signing keys" } " decide whose signatures are accepted." }
                }
                @if !organization.is_empty() && cx.allows("members.manage") {
                    li { a href=(format!("/-/org/{organization}/members")) { "Organization members" } " have access to everything in " (organization) "." }
                }
            }
        },
    )
}

/// Exact scope identities, which the command line and API take.
fn identifiers(layers: &[Layer]) -> Html {
    html! {
        details.technical {
            summary { "Identifiers for the command line and API" }
            @for layer in layers { p { (layer.name) } (ui::copyable(&layer.scope)) }
        }
    }
}

/// Finds what still reaches someone once their direct role is gone.
pub(super) fn remaining<'a>(
    layers: &'a [Layer],
    kind: &str,
    reference: &str,
) -> Vec<(&'a Layer, &'a str)> {
    layers
        .iter()
        .skip(1)
        .flat_map(|layer| {
            layer
                .members
                .iter()
                .flatten()
                .filter(|member| member.principal_kind == kind && member.principal_ref == reference)
                .map(move |member| (layer, member.role.as_str()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(kind: &str, reference: &str, role: &str) -> pb::MembershipResponse {
        pb::MembershipResponse {
            principal_kind: kind.into(),
            principal_ref: reference.into(),
            role: role.into(),
            ..Default::default()
        }
    }

    fn layer(name: &str, members: Vec<pb::MembershipResponse>) -> Layer {
        Layer {
            scope: name.into(),
            name: name.into(),
            href: None,
            members: Some(members),
        }
    }

    #[test]
    fn every_source_of_a_persons_access_is_kept_nearest_first() {
        let layers = [
            layer("registry", vec![member(USER, "a@example.com", "viewer")]),
            layer(
                "organization",
                vec![
                    member(SERVICE_ACCOUNT, "acme/ci", "maintainer"),
                    member(USER, "a@example.com", "owner"),
                ],
            ),
        ];
        let holders = holders(&layers);
        assert_eq!(holders[0].roles, [(0, "viewer"), (1, "owner")]);
        assert_eq!(holders[1].reference, "acme/ci");

        let kept = remaining(&layers, USER, "a@example.com");
        assert_eq!(kept.len(), 1, "the direct role itself doesn't remain");
        assert_eq!(kept[0].1, "owner");
    }

    #[test]
    fn a_service_account_is_not_counted_as_an_owner_who_can_recover_access() {
        let members = [
            member(USER, "a@example.com", "owner"),
            member(SERVICE_ACCOUNT, "acme/ci", "owner"),
            member(USER, "b@example.com", "admin"),
        ];
        assert_eq!(human_owners(&members), 1);
    }

    #[test]
    fn only_projects_containing_the_owner_cover_it() {
        let project = |path: &str| pb::Project {
            path: path.into(),
            authorization_scope_key: format!("project:{path}"),
            ..Default::default()
        };
        let projects = vec![project("tools"), project("tools/cli"), project("tools-old")];
        let covering = covering_projects(projects, "project:tools/cli");
        let paths: Vec<_> = covering
            .iter()
            .map(|project| project.path.as_str())
            .collect();
        assert_eq!(paths, ["tools/cli", "tools"]);
    }
}
