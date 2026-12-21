//! Repositories: named collections of versions of one container image.

use aos_hub_api as pb;
use aos_hub_db::db::OCI_REPOSITORY_DESCRIPTION_MAX_BYTES;
use aos_oci_types::RepositoryName;
use maud::{Html, html};

use super::super::Page;
use super::{count, load_repository, pull_commands, repository_href, size, tags};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Lists repositories.
pub(super) async fn list(cx: &Cx) -> Result<Html, PageError> {
    let find = cx.query.get("find");
    let response = cx
        .svc
        .list_container_repositories(
            cx.auth(),
            pb::ListContainerRepositoriesRequest {
                registry: cx.registry_slug()?.to_string(),
                repository_prefix: find.to_string(),
                lifecycle_state: String::new(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("find", find), ("page", &response.next_page_token)]));
    let first = cx
        .query
        .contains("page")
        .then(|| cx.here_with(&[("find", find)]));
    let rows: Vec<_> = response
        .repositories
        .iter()
        .map(|repository| {
            vec![
                html! {
                    a href=(repository_href(cx, &repository.repository)) { (repository.repository) }
                    @if !repository.description.is_empty() { small { (repository.description) } }
                },
                html! { (repository.tag_count) },
                html! { (size(repository.compressed_byte_size)) small { (size(repository.unique_byte_size)) " not shared" } },
                html! { (ui::status(&repository.lifecycle_state)) },
                html! { (ui::time(repository.updated_at)) },
            ]
        })
        .collect();
    let empty = if find.is_empty() {
        ui::empty(
            "No container images yet",
            "Push an image with Docker or Podman, or publish one with apr. Create a repository first to choose its name.",
            None,
        )
    } else {
        ui::empty("No repositories match", "Try the start of the name.", None)
    };
    Ok(html! {
        form.filter method="get" {
            label for="repository-find" { span.sr-only { "Find repositories by the start of their name" } }
            input.input id="repository-find" type="search" name="find" value=(find) placeholder="Name starts with";
            " " button.button.secondary type="submit" { "Find" }
        }
        (ui::table("Repositories", &["Repository", "Tags", "Size", "Status", "Updated"], &rows, empty))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

/// Shows one repository with its tags.
pub(super) async fn detail(cx: &Cx) -> Result<Page, PageError> {
    let repository = load_repository(cx, cx.query.get("repository")).await?;
    let name = repository.repository.as_str();
    let administration = cx.svc.container_rollout.administration;
    let configure = administration && cx.allows("registry.configure");
    let target = [("repository", name)];
    let body = html! {
        p { a href=(cx.page_href("containers")) { "All repositories" } }
        (ui::facts(&[
            ("Status", ui::status(&repository.lifecycle_state)),
            ("Tags", html! { (repository.tag_count) }),
            ("Image versions", html! { (repository.manifest_count) }),
            ("Size", html! { (size(repository.compressed_byte_size)) ", of which " (size(repository.unique_byte_size)) " isn't shared with other repositories" }),
            ("Visibility", html! { (ui::humanize(&repository.visibility)) }),
            ("Created", ui::time(repository.created_at)),
            ("Updated", ui::time(repository.updated_at)),
        ]))
        (ui::section("Tags", "A tag is a name that points to one image version, such as “latest”.", tags::list(cx, name).await?))
        (ui::section("Pull an image", "Add a tag name to choose a version. Without one, you get “latest”.", pull_commands(&repository.distribution_reference, None, None)))
        (ui::section("Tag history", "Every time a tag was created, moved, or deleted.", tags::history(cx, name, "").await?))
    };
    let mut page = Page::new(name.to_string(), body)
        .action_if(
            configure,
            ui::button_danger(
                "Delete repository",
                &cx.action_href_with("container-repository-delete", &target),
            ),
        )
        .action_if(
            configure,
            ui::button_secondary(
                "Edit description",
                &cx.action_href_with("container-repository-edit", &target),
            ),
        )
        .action_if(
            administration && cx.allows("publish"),
            ui::button(
                "Add a tag",
                &cx.action_href_with("container-tag-set", &target),
            ),
        );
    if !repository.description.is_empty() {
        page = page.lead(repository.description.clone());
    }
    Ok(page)
}

fn description_field(current: String) -> Field {
    Field::area("description", "Description", 3)
        .hint("What the image is for, in a sentence or two.")
        .value(current)
        .rule(Rule::MaxLength(OCI_REPOSITORY_DESCRIPTION_MAX_BYTES))
}

/// Says what is wrong with a repository name, if anything.
fn name_problem(name: &str) -> Option<String> {
    RepositoryName::parse(name).err().map(|_| {
        "Use lowercase letters, numbers, and single separators such as - . or _ between them. Use / to group repositories, like base/runtime.".to_string()
    })
}

/// Creates an empty repository.
pub(super) struct CreateRepository;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateRepository {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-repository-create",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(
            Form::new("New repository", cx.page_href("containers"))
                .intro("A repository holds every version of one container image.")
                .submit("Create repository")
                .field(
                    Field::text("name", "Name")
                        .hint("This becomes part of the address people pull from. It can't be changed later.")
                        .placeholder("base/runtime")
                        .required(),
                )
                .field(description_field(String::new())),
        )
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let name = values.get("name");
        if name.is_empty() {
            return Ok(Errors::new());
        }
        let problem = match name_problem(name) {
            Some(problem) => Some(problem),
            None => match load_repository(cx, name).await {
                Ok(_) => Some("A repository with this name already exists.".to_string()),
                Err(PageError::NotFound | PageError::Rpc(RpcError::NotFound(_))) => None,
                Err(error) => return Err(error),
            },
        };
        Ok(problem
            .map(|problem| ("name".to_string(), problem))
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let response = cx
            .svc
            .plan_create_container_repository(
                cx.auth(),
                pb::PlanCreateContainerRepositoryRequest {
                    registry: cx.registry_slug()?.to_string(),
                    repository: values.get("name").to_string(),
                    description: values.get("description").to_string(),
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(Review::planned(
            response,
            format!("create the repository {}.", values.get("name")),
        )?
        .change(Change::add("Repository", values.get("name")))
        .confirm("Create repository"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .create_container_repository(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Repository created",
            repository_href(cx, values.get("name")),
        ))
    }
}

/// Changes a repository's description.
pub(super) struct EditRepository;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditRepository {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-repository-edit",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let repository = load_repository(cx, values.get("repository")).await?;
        Ok(Form::new(
            format!("Edit {}", repository.repository),
            repository_href(cx, &repository.repository),
        )
        .submit("Save")
        .field(Field::hidden("repository", repository.repository))
        .field(Field::hidden("version", repository.resource_version))
        .field(description_field(repository.description)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = load_repository(cx, values.get("repository")).await?;
        let response = cx
            .svc
            .plan_update_container_repository(
                cx.auth(),
                pb::PlanUpdateContainerRepositoryRequest {
                    registry: cx.registry_slug()?.to_string(),
                    repository: current.repository.clone(),
                    description: values.get("description").to_string(),
                    update_mask: vec!["description".to_string()],
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(Review::planned(
            response,
            format!("change the description of {}.", current.repository),
        )?
        .changes([Change::update(
            "Description",
            current.description,
            values.get("description"),
        )])
        .confirm("Save"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .update_container_repository(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Description saved",
            repository_href(cx, values.get("repository")),
        ))
    }
}

/// Deletes an empty repository.
pub(super) struct DeleteRepository;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteRepository {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-repository-delete",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let repository = load_repository(cx, values.get("repository")).await?;
        Ok(Form::new(
            format!("Delete {}", repository.repository),
            repository_href(cx, &repository.repository),
        )
        .field(Field::hidden("repository", repository.repository)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let repository = load_repository(cx, values.get("repository")).await?;
        let name = repository.repository.clone();
        let summary = format!("delete the repository {name}.");
        if repository.tag_count > 0 || repository.manifest_count > 0 {
            return Ok(Review::direct(summary)
                .change(Change::remove("Repository", name.clone()))
                .blocker(format!(
                    "This repository still holds {} and {}. Delete its tags, then run a cleanup to remove the images. Tags that belong to a release can't be deleted by themselves",
                    count(repository.tag_count, "tag", "tags"),
                    count(repository.manifest_count, "image version", "image versions"),
                ))
                .illustration(html! {
                    p { a href=(repository_href(cx, &name)) { "See its tags" } " or " a href=(super::view_href(cx, "cleanup")) { "open cleanup" } "." }
                }));
        }
        let response = cx
            .svc
            .plan_delete_container_repository(
                cx.auth(),
                pb::PlanDeleteContainerRepositoryRequest {
                    registry: cx.registry_slug()?.to_string(),
                    repository: name.clone(),
                    expected_resource_version: repository.resource_version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, summary)?
            .change(Change::remove("Repository", name.clone()))
            .consequence("It's empty, so no images are lost.")
            .consequence("Pushing an image to this name later creates the repository again.")
            .confirm("Delete repository")
            .type_to_confirm(name);
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_container_repository(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Repository deleted",
            cx.page_href("containers"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_names_follow_the_distribution_grammar() {
        assert_eq!(name_problem("base/runtime"), None);
        assert!(name_problem("Base").is_some());
        assert!(name_problem("base//runtime").is_some());
        assert!(name_problem("base runtime").is_some());
    }
}
