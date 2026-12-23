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
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

const NAME_LIMIT: usize = 120;

/// Lists projects as an indented tree.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let organization = cx.org_slug()?;
    let (projects, registries) = futures_util::future::join(
        shared::projects(cx, organization),
        shared::registries(cx, organization),
    )
    .await;
    let (projects, registries) = (projects?, registries?);
    let can_edit = cx.allows("registry.configure");
    let create = ui::button("Create project", &cx.action_href("project-create"));

    let rows: Vec<_> = projects
        .iter()
        .map(|project| {
            let held = held_by(&project.path, organization, &registries).len();
            vec![
                html! {
                    (project.name)
                    small { @if project.path.is_empty() { "Organization root" } @else { code { (project.path) } } }
                },
                html! {
                    @if held == 0 { span.dim { "Empty" } }
                    @else { (counted(held, "registry", "registries")) }
                },
                html! { (ui::time(project.created_at)) },
                html! {
                    @if can_edit {
                        a href=(cx.action_href_with("registry-create", &[("project", &project.path)]))
                            aria-label=(format!("Add registry to {}", project.name)) {
                            "+ Registry"
                        }
                        " "
                        a href=(cx.action_href_with("project-create", &[("parent", &project.path)]))
                            aria-label=(format!("Add subproject under {}", project.name)) {
                            "+ Subproject"
                        }
                        @if held == 0 {
                            " "
                            a href=(cx.action_href_with("project-delete", &[("path", &project.path)]))
                                aria-label=(format!("Delete {}", project.name)) {
                                "Delete"
                            }
                        }
                    }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Projects",
        &["Project", "Registries", "Created", "Actions"],
        &rows,
        ui::empty("No projects", can_edit.then(|| create.clone())),
    );

    Ok(
        Page::new("Projects", ui::filterable("projects", rows.len(), table))
            .action_if(can_edit && !rows.is_empty(), create),
    )
}

/// Bookmarkable entry page for project creation.
pub(super) fn start(cx: &Cx) -> Page {
    shared::start_page(
        "Create project",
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
        Ok(Form::new("Create project", cx.page_href("projects"))
            .field(
                Field::text("path", "Slug")
                    .hint("Lowercase slug used in URLs. Permanent.")
                    .placeholder("platform")
                    .required(),
            )
            .field(
                Field::text("name", "Display name")
                    .placeholder("Platform team")
                    .rule(Rule::MaxLength(NAME_LIMIT)),
            )
            .field(
                location_field(cx, "parent", "Parent")
                    .await?
                    .hint("Affects URL path only. Roles are not inherited by child projects."),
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
                format!("Project {path} already exists. Choose another slug."),
            );
        } else if shared::registries(cx, organization)
            .await?
            .iter()
            .any(|registry| registry.slug == format!("{organization}/{path}"))
        {
            errors.insert(
                "path".to_string(),
                format!("Registry {path} already exists. Choose another slug."),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.org_slug()?.to_string();
        let path = full_path(values);
        let name = values
            .optional("name")
            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(&path).to_string());
        let response = cx
            .svc
            .plan_create_project(
                cx.auth(),
                pb::PlanCreateProjectRequest {
                    org_slug: organization.clone(),
                    path: path.clone(),
                    name: name.clone(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await
            .map_err(|error| {
                shared::taken(
                    error,
                    "path",
                    format!("Project {path} already exists. Choose another slug."),
                )
            })?;
        Ok(
            Review::planned(response, format!("create project {organization}/{path}."))?
                .change(Change::add("Slug", format!("{organization}/{path}")))
                .change(Change::add("Display name", &name))
                .consequence("Slug is permanent.")
                .consequence("Roles are not inherited by child projects.")
                .confirm("Create project"),
        )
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
        let organization = cx.org_slug()?;
        let project = load(cx, values.get("path")).await?;
        let full_slug = project_slug(organization, &project.path);
        Ok(Form::new("Delete project", cx.page_href("projects"))
            .step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Organization", html! { code { (organization) } }),
                        ("Project", html! { code { (full_slug) } }),
                    ]))
                    .field(Field::hidden("path", project.path))
                    .field(Field::hidden("version", project.resource_version)),
            )
            .submit("Delete project"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.org_slug()?;
        let project = load(cx, values.get("path")).await?;
        let registries = shared::registries(cx, organization).await?;
        let full_slug = project_slug(organization, &project.path);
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
            format!("delete project {full_slug} in {organization}."),
        )?
        .change(Change::remove("Organization", organization))
        .change(Change::remove("Project", &full_slug))
        .consequence("Project-scoped roles stop working. Organization roles remain.")
        .consequence("Re-creating this slug does not restore previous roles.")
        .confirm("Delete project");
        for registry in held_by(&project.path, organization, &registries) {
            review = review.blocker(format!(
                "Contains registry {}. Delete it first.",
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

fn project_slug(organization: &str, path: &str) -> String {
    if path.is_empty() {
        organization.to_string()
    } else {
        format!("{organization}/{path}")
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
