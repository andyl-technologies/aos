//! Projects: folders that group registries and let access be granted together.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::shared::{self, counted, segment_problem};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

const NAME_LIMIT: usize = 120;

/// Lists projects as an indented tree.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let organization = cx.org_slug()?;
    let projects = shared::projects(cx, organization).await?;
    let registries = shared::registries(cx, organization).await?;
    let can_edit = cx.allows("registry.configure");
    let create = ui::button("Create project", &cx.action_href("project-create"));

    let rows: Vec<_> = projects
        .iter()
        .map(|project| {
            let held = held_by(&project.path, organization, &registries).len();
            vec![
                html! {
                    (project.name)
                    small { @if project.path.is_empty() { "Top level of the organization" } @else { code { (project.path) } } }
                },
                html! {
                    @if held == 0 { span.dim { "Empty" } }
                    @else { (counted(held, "registry", "registries")) }
                },
                html! { (ui::time(project.created_at)) },
                html! {
                    @if can_edit {
                        a href=(cx.action_href_with("registry-create", &[("project", &project.path)])) {
                            "Add registry" span.sr-only { " to " (project.name) }
                        }
                        " "
                        a href=(cx.action_href_with("project-create", &[("parent", &project.path)])) {
                            "Add project inside" span.sr-only { " " (project.name) }
                        }
                        @if held == 0 {
                            " "
                            a href=(cx.action_href_with("project-delete", &[("path", &project.path)])) {
                                "Delete" span.sr-only { " " (project.name) }
                            }
                        }
                    }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Projects",
        &["Project", "Contains", "Created", "Actions"],
        &rows,
        ui::empty(
            "No projects yet",
            "Projects are optional. Use them when several registries belong together, so you can give a team access to all of them at once.",
            can_edit.then(|| create.clone()),
        ),
    );

    Ok(
        Page::new("Projects", ui::filterable("projects", rows.len(), table))
            .lead("Projects group registries, like folders. A role given on a project applies to every registry directly inside it.")
            .action_if(can_edit && !rows.is_empty(), create),
    )
}

/// Explains project creation at its bookmarkable address.
pub(super) fn start(cx: &Cx) -> Page {
    shared::start_page(
        "Create a project",
        "A project is a folder for registries that belong together.",
        &[
            "Decide on a short name. It becomes part of the address of every registry inside.",
            "Projects can contain other projects, but each one has its own access.",
        ],
        "Create project",
        &cx.action_href("project-create"),
    )
}

/// Returns the registries placed directly in `path`.
fn held_by<'a>(
    path: &str,
    organization: &str,
    registries: &'a [pb::Registry],
) -> Vec<&'a pb::Registry> {
    // The root project stands for the organization itself.
    let project = if path.is_empty() {
        organization.to_string()
    } else {
        format!("{organization}/{path}")
    };
    registries
        .iter()
        .filter(|registry| {
            registry
                .slug
                .rsplit_once('/')
                .is_some_and(|(parent, _)| parent == project)
        })
        .collect()
}

/// Joins the chosen parent and the new project's own path.
fn full_path(values: &Values) -> String {
    let own = values.get("path").trim_matches('/');
    match values.get("parent") {
        "" => own.to_string(),
        parent => format!("{parent}/{own}"),
    }
}

/// Offers the organization itself and every project as a location.
pub(super) async fn location_field(
    cx: &Cx,
    name: &'static str,
    label: &str,
) -> Result<Field, PageError> {
    let organization = cx.org_slug()?;
    let projects = shared::projects(cx, organization).await?;
    let mut choices = vec![Choice::new("", format!("{organization} (no project)"))];
    choices.extend(
        projects
            .iter()
            .filter(|project| !project.path.is_empty())
            .map(|project| Choice::new(&project.path, &project.path).about(&project.name)),
    );
    Ok(Field::select(name, label, choices))
}

/// Creates a project.
pub(super) struct CreateProject;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateProject {
    fn meta(&self) -> Meta {
        Meta {
            key: "project-create",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new("Create a project", cx.page_href("projects"))
            .intro("The address can't be changed later, because links and commands depend on it.")
            .field(
                Field::text("name", "Name")
                    .hint("What people see, such as “Platform team”.")
                    .required()
                    .rule(Rule::MaxLength(NAME_LIMIT)),
            )
            .field(
                location_field(cx, "parent", "Inside")
                    .await?
                    .help("This only affects the address. Access isn't inherited between projects: give roles on each project separately, or on the whole organization."),
            )
            .field(
                Field::text("path", "Address")
                    .hint("A short lowercase name used in links, such as “platform”.")
                    .placeholder("platform")
                    .required(),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let own = values.get("path").trim_matches('/');
        if own.is_empty() {
            return Ok(errors);
        }
        if let Some(problem) = own.split('/').find_map(segment_problem) {
            errors.insert("path".to_string(), problem.to_string());
            return Ok(errors);
        }

        let path = full_path(values);
        let organization = cx.org_slug()?;
        if shared::projects(cx, organization)
            .await?
            .iter()
            .any(|project| project.path == path)
        {
            errors.insert(
                "path".to_string(),
                format!("There's already a project at {path}. Choose another address."),
            );
        } else if shared::registries(cx, organization)
            .await?
            .iter()
            .any(|registry| registry.slug == format!("{organization}/{path}"))
        {
            errors.insert(
                "path".to_string(),
                format!("A registry already uses {path}. Choose another address."),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.org_slug()?.to_string();
        let path = full_path(values);
        let name = values.get("name");
        let response = cx
            .svc
            .plan_create_project(
                cx.auth(),
                pb::PlanCreateProjectRequest {
                    org_slug: organization.clone(),
                    path: path.clone(),
                    name: name.to_string(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await
            .map_err(|error| {
                shared::taken(
                    error,
                    "path",
                    format!("There's already a project at {path}. Choose another address."),
                )
            })?;
        Ok(Review::planned(response, format!("create the project “{name}”."))?
            .change(Change::add("Name", name))
            .change(Change::add("Address", format!("{organization}/{path}")))
            .consequence("It starts empty. Nobody's access changes until you add registries to it or give someone a role on it.")
            .consequence("Its address is permanent. You can delete it while it's empty.")
            .confirm("Create project"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_create_project(cx.auth(), confirm!(confirmed, ApplyProjectMutationRequest))
            .await?;
        Ok(Receipt::done("Project created", cx.page_href("projects")))
    }
}

/// Deletes an empty project.
pub(super) struct DeleteProject;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteProject {
    fn meta(&self) -> Meta {
        Meta {
            key: "project-delete",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let project = load(cx, values.get("path")).await?;
        Ok(Form::new("Delete a project", cx.page_href("projects"))
            .field(Field::hidden("path", project.path))
            .field(Field::hidden("version", project.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.org_slug()?;
        let project = load(cx, values.get("path")).await?;
        let registries = shared::registries(cx, organization).await?;
        let response = cx
            .svc
            .plan_delete_project(
                cx.auth(),
                pb::PlanDeleteProjectRequest {
                    org_slug: organization.to_string(),
                    path: project.path.clone(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(
            response,
            format!("delete the project “{}”.", project.name),
        )?
        .change(Change::remove(
            "Project",
            if project.path.is_empty() {
                &project.name
            } else {
                &project.path
            },
        ))
        .consequence("Roles given on this project stop working. Roles on the organization stay.")
        .consequence(
            "You can create a project with the same address again, but its roles don't come back.",
        )
        .confirm("Delete project");
        for registry in held_by(&project.path, organization, &registries) {
            review = review.blocker(format!(
                "The registry {} is in this project. Delete it first.",
                registry.slug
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
            .apply_delete_project(cx.auth(), confirm!(confirmed, ApplyProjectMutationRequest))
            .await?;
        Ok(Receipt::done("Project deleted", cx.page_href("projects")))
    }
}

async fn load(cx: &Cx, path: &str) -> Result<pb::Project, PageError> {
    shared::projects(cx, cx.org_slug()?)
        .await?
        .into_iter()
        .find(|project| project.path == path)
        .ok_or(PageError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nested_project_keeps_its_parent_in_the_path() {
        assert_eq!(full_path(&Values::from_body(b"path=web")), "web");
        assert_eq!(
            full_path(&Values::from_body(b"parent=platform&path=/web/")),
            "platform/web"
        );
    }

    #[test]
    fn a_project_holds_only_registries_directly_inside_it() {
        let registry = |slug: &str| pb::Registry {
            slug: slug.into(),
            ..Default::default()
        };
        let all = [
            registry("acme/platform/tools"),
            registry("acme/platform/web/site"),
            registry("acme/platform-old/tools"),
            registry("acme/platform"),
        ];
        let held = held_by("platform", "acme", &all);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].slug, "acme/platform/tools");

        let root = held_by("", "acme", &all);
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].slug, "acme/platform");
    }
}
