//! Tags: names that point to one image version.

use aos_hub_api as pb;
use aos_oci_types::{Sha256Digest, Tag};
use maud::{Html, html};

use super::super::Page;
use super::{image_href, load_repository, pull_commands, repository_href, short, tag_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::actors::Actors;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Errors, Field, Form, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Filter values and their labels.
const OWNERS: &[(&str, &str)] = &[
    ("", "All"),
    ("manual", "Movable"),
    ("release", "Releases"),
    ("channel", "Channels"),
];

/// Lists a repository's tags.
pub(super) async fn list(cx: &Cx, repository: &str) -> Result<Html, PageError> {
    let owner = cx.query.get("owner");
    let find = cx.query.get("find");
    let page = cx.query.get("tags");
    let response = cx
        .svc
        .list_container_tags(
            cx.auth(),
            pb::ListContainerTagsRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: repository.to_string(),
                tag_prefix: find.to_string(),
                ownership_kind: owner.to_string(),
                page_size: PAGE_SIZE,
                page_token: page.to_string(),
            },
        )
        .await?;
    let filter = [("repository", repository), ("owner", owner), ("find", find)];
    let next = (!response.next_page_token.is_empty()).then(|| {
        cx.here_with(&[
            filter[0],
            filter[1],
            filter[2],
            ("tags", &response.next_page_token),
        ])
    });
    let first = (!page.is_empty()).then(|| cx.here_with(&filter));
    let rows: Vec<_> = response
        .tags
        .iter()
        .map(|tag| {
            vec![
                html! { a href=(tag_href(cx, repository, &tag.tag)) { (tag.tag) } },
                html! { a href=(image_href(cx, repository, &tag.digest, &tag.release)) { code { (short(&tag.digest)) } } },
                managed_by(tag),
                html! { (ui::time(tag.updated_at)) },
                html! { @if can_change(cx, tag) { (controls(cx, tag)) } },
            ]
        })
        .collect();
    let filtered = !owner.is_empty() || !find.is_empty();
    let empty = if filtered {
        ui::empty("No tags match", "Try a different filter.", None)
    } else {
        ui::empty(
            "No tags yet",
            "Pushing an image with a tag, or releasing one, adds it here.",
            None,
        )
    };
    Ok(html! {
        nav.local-nav aria-label="Filter tags" {
            @for (value, label) in OWNERS {
                a href=(cx.here_with(&[("repository", repository), ("owner", value), ("find", find)]))
                    aria-current=[(*value == owner).then_some("page")] { (label) }
            }
        }
        form.filter method="get" {
            input type="hidden" name="repository" value=(repository);
            input type="hidden" name="owner" value=(owner);
            label for="tag-find" { span.sr-only { "Find tags by the start of their name" } }
            input.input id="tag-find" type="search" name="find" value=(find) placeholder="Name starts with";
            " " button.button.secondary type="submit" { "Find" }
        }
        (ui::table("Tags", &["Tag", "Image", "Managed by", "Updated", "Actions"], &rows, empty))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

/// Says what controls a tag. Only tags people set by hand can be moved here.
fn managed_by(tag: &pb::ContainerTag) -> Html {
    let slug = tag.registry.as_str();
    match tag.ownership_kind.as_str() {
        "release" => html! {
            (ui::badge(Tone::Good, "Protected")) " "
            a href=(format!("/{slug}/-/releases/{}", tag.release)) { "Release " (tag.release) }
        },
        "channel" => html! {
            (ui::badge(Tone::Good, "Protected")) " "
            a href=(format!("/{slug}/-/channels")) { "Channel " (tag.channel) }
        },
        _ => ui::badge(Tone::Quiet, "People"),
    }
}

fn can_change(cx: &Cx, tag: &pb::ContainerTag) -> bool {
    tag.ownership_kind == "manual"
        && cx.svc.container_rollout.administration
        && cx.allows("publish")
}

fn controls(cx: &Cx, tag: &pb::ContainerTag) -> Html {
    let target = [
        ("repository", tag.repository.as_str()),
        ("tag", tag.tag.as_str()),
    ];
    html! {
        a href=(cx.action_href_with("container-tag-set", &target)) { "Move" span.sr-only { " " (tag.tag) } } " "
        a href=(cx.action_href_with("container-tag-delete", &target)) { "Delete" span.sr-only { " " (tag.tag) } }
    }
}

/// Renders the history of one tag, or of every tag when `tag` is empty.
pub(super) async fn history(cx: &Cx, repository: &str, tag: &str) -> Result<Html, PageError> {
    let page = cx.query.get("history");
    let response = cx
        .svc
        .list_container_tag_history(
            cx.auth(),
            pb::ListContainerTagHistoryRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: repository.to_string(),
                tag: tag.to_string(),
                page_size: PAGE_SIZE,
                page_token: page.to_string(),
            },
        )
        .await?;
    let mut here = vec![("repository", repository)];
    if !tag.is_empty() {
        here.push(("tag", tag));
    }
    let first = (!page.is_empty()).then(|| cx.here_with(&here));
    let next = (!response.next_page_token.is_empty()).then(|| {
        here.push(("history", &response.next_page_token));
        cx.here_with(&here)
    });
    let image = |digest: &str| {
        html! {
            @if digest.is_empty() { span.dim { "Nothing" } }
            @else { a href=(image_href(cx, repository, digest, "")) { code { (short(digest)) } } }
        }
    };
    let actors = Actors::load(
        cx,
        response
            .entries
            .iter()
            .map(|entry| entry.actor.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = response
        .entries
        .iter()
        .map(|entry| {
            vec![
                html! { (entry.tag) },
                html! { (ui::humanize(&entry.operation)) },
                image(&entry.previous_digest),
                image(&entry.digest),
                html! { (actors.name(&entry.actor)) },
                html! { (ui::time(entry.created_at)) },
            ]
        })
        .collect();
    Ok(html! {
        (ui::table("Tag history", &["Tag", "What happened", "Pointed to", "Now points to", "By", "When"], &rows,
            html! { p.dim { "Nothing has been recorded yet." } }))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

/// Shows one tag and which image each kind of machine gets from it.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let repository = load_repository(cx, cx.query.get("repository")).await?;
    let name = repository.repository.as_str();
    let tag = load(cx, name, cx.query.get("tag"))
        .await?
        .ok_or(PageError::NotFound)?;
    let body = html! {
        p { a href=(repository_href(cx, name)) { "All tags in " (name) } }
        (ui::facts(&[
            ("Image", html! { a href=(image_href(cx, name, &tag.digest, &tag.release)) { "Look inside" } " " (ui::hash(&tag.digest)) }),
            ("Managed by", managed_by(&tag)),
            ("Created", ui::time(tag.created_at)),
            ("Moved", ui::time(tag.updated_at)),
        ]))
        @if tag.ownership_kind != "manual" {
            (ui::note(Tone::Quiet, "This tag is protected", html! {
                p { "It's part of a signed release or channel, so it can't be moved or deleted here. It changes when you publish a release or move the channel." }
            }))
        }
        (ui::section("Pull this tag", "", pull_commands(&repository.distribution_reference, Some(&tag.tag), None)))
        (ui::section("Pull this exact image", "The digest always gives you the same bytes, even after someone moves the tag.", pull_commands(&repository.distribution_reference, None, Some(&tag.digest))))
        (ui::section("What a machine gets", "One tag can hold images for several kinds of machine. Check which one a machine would download.", resolver(cx, &tag).await?))
        (ui::section("History", "", history(cx, name, &tag.tag).await?))
    };
    let target = [("repository", name), ("tag", tag.tag.as_str())];
    let changeable = can_change(cx, &tag);
    Ok(Page::new(format!("{name}:{}", tag.tag), body)
        .action_if(
            changeable,
            ui::button_danger(
                "Delete tag",
                &cx.action_href_with("container-tag-delete", &target),
            ),
        )
        .action_if(
            changeable,
            ui::button(
                "Move tag",
                &cx.action_href_with("container-tag-set", &target),
            ),
        ))
}

async fn resolver(cx: &Cx, tag: &pb::ContainerTag) -> Result<Html, PageError> {
    let query = &cx.query;
    let system = match query.get("os") {
        "" => "linux",
        system => system,
    };
    let architecture = query.get("arch");
    let form = html! {
        form.action-form method="get" {
            input type="hidden" name="repository" value=(tag.repository);
            input type="hidden" name="tag" value=(tag.tag);
            div.field {
                label.field-label for="resolve-arch" { "Processor" }
                input.input id="resolve-arch" name="arch" value=(architecture) placeholder="amd64" list="resolve-arch-list" required;
                datalist id="resolve-arch-list" { option value="amd64" {} option value="arm64" {} option value="riscv64" {} }
            }
            details.technical {
                summary { "More options" }
                @for (name, label, value) in [
                    ("os", "Operating system", system),
                    ("variant", "Processor variant", query.get("variant")),
                    ("osversion", "Operating system version", query.get("osversion")),
                    ("osfeatures", "Required system features, separated by commas", query.get("osfeatures")),
                ] {
                    div.field {
                        label.field-label for=(format!("resolve-{name}")) { (label) }
                        input.input id=(format!("resolve-{name}")) name=(name) value=(value);
                    }
                }
            }
            div.form-actions { button.button.secondary type="submit" { "Check" } }
        }
    };
    if architecture.is_empty() {
        return Ok(form);
    }
    let result = cx
        .svc
        .resolve_container_tag(
            cx.auth(),
            pb::ResolveContainerTagRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: tag.repository.clone(),
                tag: tag.tag.clone(),
                operating_system: system.to_string(),
                architecture: architecture.to_string(),
                variant: query.get("variant").to_string(),
                os_version: query.get("osversion").to_string(),
                os_features: query
                    .get("osfeatures")
                    .split(',')
                    .map(str::trim)
                    .filter(|feature| !feature.is_empty())
                    .map(ToString::to_string)
                    .collect(),
            },
        )
        .await;
    let answer = match result {
        Ok(response) => {
            let digest = response
                .selected_platform
                .map(|platform| platform.manifest_digest)
                .or_else(|| response.manifest.map(|manifest| manifest.digest))
                .unwrap_or_default();
            ui::note(
                Tone::Good,
                "There's an image for this machine",
                html! {
                    p { a href=(image_href(cx, &tag.repository, &digest, "")) { "Look inside" } " " (ui::hash(&digest)) }
                },
            )
        }
        Err(RpcError::NotFound(_)) => ui::note(
            Tone::Warn,
            "No image for this machine",
            html! { p { "Pulling this tag there would fail. Publish an image for that processor and system first." } },
        ),
        Err(RpcError::InvalidArgument(message) | RpcError::FailedPrecondition(message)) => {
            ui::note(
                Tone::Bad,
                "The Hub couldn't choose an image",
                html! { p { (sentence(&message)) } },
            )
        }
        Err(error) => return Err(error.into()),
    };
    Ok(html! { (form) (answer) })
}

/// Reads a tag; `None` when it doesn't exist.
async fn load(cx: &Cx, repository: &str, tag: &str) -> Result<Option<pb::ContainerTag>, PageError> {
    let result = cx
        .svc
        .get_container_tag(
            cx.auth(),
            pb::GetContainerTagRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: repository.to_string(),
                tag: tag.to_string(),
            },
        )
        .await;
    match result {
        Ok(response) => Ok(response.tag),
        Err(RpcError::NotFound(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn protected_message(tag: &pb::ContainerTag) -> String {
    format!(
        "{} belongs to a signed release or channel, so it can't be moved or deleted by itself.",
        tag.tag
    )
}

/// Creates a tag, or points an existing one at another image.
pub(super) struct SetTag;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SetTag {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-tag-set",
            permission: "publish",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let repository = load_repository(cx, values.get("repository"))
            .await?
            .repository;
        let prefilled = values.get("tag").to_string();
        let moving = !prefilled.is_empty() && load(cx, &repository, &prefilled).await?.is_some();
        let title = if moving {
            format!("Move {repository}:{prefilled}")
        } else {
            format!("Add a tag to {repository}")
        };
        Ok(Form::new(title, repository_href(cx, &repository))
            .intro("People who pull the tag get whichever image it points to at that moment.")
            .field(Field::hidden("repository", repository))
            .field(
                Field::text("tag", "Tag")
                    .hint("Letters, numbers, periods, hyphens, and underscores. If the tag exists, it moves.")
                    .placeholder("stable")
                    .value(prefilled)
                    .required(),
            )
            .field(
                Field::combobox("image", "Image it should point to")
                    .hint("Choose an image by one of its tags, or paste a digest.")
                    .help("A digest identifies the exact contents of an image. It starts with sha256: and never changes.")
                    .required(),
            ))
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "image" || values.get("repository").is_empty() {
            return Ok(Vec::new());
        }
        let response = cx
            .svc
            .list_container_tags(
                cx.auth(),
                pb::ListContainerTagsRequest {
                    registry: cx.registry_slug()?.to_string(),
                    repository: values.get("repository").to_string(),
                    tag_prefix: if query.starts_with("sha256:") {
                        String::new()
                    } else {
                        query.to_string()
                    },
                    ownership_kind: String::new(),
                    page_size: 20,
                    page_token: String::new(),
                },
            )
            .await?;
        Ok(response
            .tags
            .into_iter()
            .filter(|tag| !query.starts_with("sha256:") || tag.digest.starts_with(query))
            .map(|tag| Suggestion {
                label: tag.tag,
                about: format!("Image {}", short(&tag.digest)),
                value: tag.digest,
            })
            .collect())
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let repository = values.get("repository");
        let tag = values.get("tag");
        if !tag.is_empty() {
            if Tag::parse(tag).is_err() {
                errors.insert("tag".into(), "Use up to 128 letters, numbers, periods, hyphens, and underscores. Start with a letter, number, or underscore.".into());
            } else if let Some(current) = load(cx, repository, tag).await?
                && current.ownership_kind != "manual"
            {
                errors.insert(
                    "tag".into(),
                    format!("{} Choose another name.", protected_message(&current)),
                );
            }
        }

        let image = values.get("image");
        if !image.is_empty() {
            if Sha256Digest::parse(image).is_err() {
                errors.insert(
                    "image".into(),
                    "Choose an image from the list, or paste a digest that starts with sha256:."
                        .into(),
                );
            } else {
                let found = cx
                    .svc
                    .get_container_manifest(
                        cx.auth(),
                        pb::GetContainerManifestRequest {
                            registry: cx.registry_slug()?.to_string(),
                            repository: repository.to_string(),
                            digest: image.to_string(),
                        },
                    )
                    .await;
                match found {
                    Ok(_) => {}
                    Err(RpcError::NotFound(_)) => {
                        errors.insert(
                            "image".into(),
                            "This repository doesn't have that image. Push it here first.".into(),
                        );
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let repository = values.get("repository");
        let tag = values.get("tag");
        let image = values.get("image");
        let current = load(cx, repository, tag).await?;
        if current
            .as_ref()
            .is_some_and(|current| current.digest == image)
        {
            return Err(ActionError::field(
                "image",
                "The tag already points to this image. Choose another one.",
            ));
        }
        let response = cx
            .svc
            .plan_set_container_tag(
                cx.auth(),
                pb::PlanSetContainerTagRequest {
                    registry: cx.registry_slug()?.to_string(),
                    repository: repository.to_string(),
                    tag: tag.to_string(),
                    target_digest: image.to_string(),
                    expected_resource_version: current
                        .as_ref()
                        .map(|current| current.resource_version.clone()),
                    expected_digest: current.as_ref().map(|current| current.digest.clone()),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = match current {
            None => Review::planned(response, format!("add the tag {tag} to {repository}."))?
                .change(Change::add("Tag", tag))
                .change(Change::add("Points to", image))
                .confirm("Add tag"),
            Some(current) => Review::planned(
                response,
                format!("move the tag {tag} in {repository} to another image."),
            )?
            .changes([Change::update("Points to", current.digest, image)])
            .consequence("The next person or machine that pulls this tag gets the new image. Containers that already run aren't affected.")
            .consequence("The tag's history keeps the old image, so you can move it back.")
            .confirm("Move tag"),
        };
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
            .set_container_tag(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Tag saved",
            tag_href(cx, values.get("repository"), values.get("tag")),
        ))
    }
}

/// Deletes a tag that people set by hand.
pub(super) struct DeleteTag;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteTag {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-tag-delete",
            permission: "publish",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let tag = load(cx, values.get("repository"), values.get("tag"))
            .await?
            .ok_or(PageError::NotFound)?;
        Ok(Form::new(
            format!("Delete {}:{}", tag.repository, tag.tag),
            tag_href(cx, &tag.repository, &tag.tag),
        )
        .field(Field::hidden("repository", tag.repository))
        .field(Field::hidden("tag", tag.tag)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let tag = load(cx, values.get("repository"), values.get("tag"))
            .await?
            .ok_or(PageError::NotFound)?;
        let summary = format!("delete the tag {}:{}.", tag.repository, tag.tag);
        if tag.ownership_kind != "manual" {
            return Ok(Review::direct(summary).blocker(protected_message(&tag)));
        }
        let policy = super::settings::load_retention(cx).await?;
        let response = cx
            .svc
            .plan_unset_container_tag(
                cx.auth(),
                pb::PlanUnsetContainerTagRequest {
                    registry: cx.registry_slug()?.to_string(),
                    repository: tag.repository.clone(),
                    tag: tag.tag.clone(),
                    expected_resource_version: tag.resource_version,
                    expected_digest: tag.digest.clone(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let grace = policy
            .untagged_grace_period_secs
            .max(policy.deleted_tag_history_period_secs);
        let mut review = Review::planned(response, summary)?
            .change(Change::remove("Tag", tag.tag))
            .change(Change::remove("Pointed to", tag.digest))
            .consequence("Anything that pulls this tag starts to fail.")
            .consequence(format!(
                "The image itself stays for now. If nothing else uses it, a cleanup can delete it after {}.",
                ui::duration(super::seconds(grace))
            ))
            .confirm("Delete tag");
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
            .unset_container_tag(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Tag deleted",
            repository_href(cx, values.get("repository")),
        ))
    }
}
