//! Signed images that were published, or are being uploaded.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::{image_href, registry_slug, tag_href, unavailable, view_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, with_query};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Filter values and their labels.
const STATES: &[(&str, &str)] = &[
    ("", "All"),
    ("preparing", "Uploading"),
    ("ready", "Published"),
    ("aborted", "Cancelled"),
    ("failed", "Failed"),
];

/// Lists publications of signed images.
pub(super) async fn list(cx: &Cx) -> Result<Html, PageError> {
    if !cx.allows("publish") {
        return Ok(ui::empty(
            "You can't see uploads",
            "Only people who can publish to this registry see its uploads. Ask an administrator for the publish permission.",
            None,
        ));
    }
    let state = cx.query.get("state");
    let repository = cx.query.get("repository");
    let response = cx
        .svc
        .list_container_publications(
            cx.auth(),
            pb::ListContainerPublicationsRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: repository.to_string(),
                state: state.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let filter = [
        ("view", "uploads"),
        ("state", state),
        ("repository", repository),
    ];
    let next = (!response.next_page_token.is_empty()).then(|| {
        cx.here_with(&[
            filter[0],
            filter[1],
            filter[2],
            ("page", &response.next_page_token),
        ])
    });
    let first = cx.query.contains("page").then(|| cx.here_with(&filter));
    let rows: Vec<_> = response
        .publications
        .iter()
        .map(|publication| {
            let (tone, label) = state_label(&publication.state);
            vec![
                html! {
                    a href=(detail_href(cx, &publication.publication_id)) { (title(publication)) }
                },
                ui::badge(tone, label),
                html! { (ui::time(publication.created_at)) },
                html! { (ui::time(publication.committed_at)) },
            ]
        })
        .collect();
    let empty = if state.is_empty() {
        ui::empty(
            "No signed images yet",
            "Release a container package with apr to publish a signed image. Images pushed with Docker or Podman appear under Repositories.",
            None,
        )
    } else {
        ui::empty("No matching images", "Try a different filter.", None)
    };
    Ok(html! {
        @if !cx.svc.container_rollout.verified_publication { (unavailable("Publishing signed images")) }
        nav.local-nav aria-label="Filter by status" {
            @for (value, label) in STATES {
                a href=(cx.here_with(&[("view", "uploads"), ("state", value), ("repository", repository)]))
                    aria-current=[(*value == state).then_some("page")] { (label) }
            }
        }
        (ui::table("Published images", &["Image", "Status", "Started", "Published"], &rows, empty))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

/// Shows one publication.
pub(super) async fn detail(cx: &Cx) -> Result<Page, PageError> {
    let publication = load(cx, cx.query.get("upload")).await?;
    let (tone, label) = state_label(&publication.state);
    let repository = publication.repository.as_str();
    let waiting = publication.state == "preparing";
    let body = html! {
        p { a href=(view_href(cx, "uploads")) { "All published images" } }
        (ui::facts(&[
            ("Status", ui::badge(tone, label)),
            ("Repository", html! { a href=(super::repository_href(cx, repository)) { (repository) } }),
            ("Tag", html! {
                @if publication.target_tag.is_empty() { span.dim { "None" } }
                @else { a href=(tag_href(cx, repository, &publication.target_tag)) { (publication.target_tag) } }
            }),
            ("Image", html! {
                @if publication.state == "ready" { a href=(image_href(cx, repository, &publication.root_digest, "")) { "Look inside" } " " }
                (ui::hash(&publication.root_digest))
            }),
            ("Started", ui::time(publication.created_at)),
            ("Published", ui::time(publication.committed_at)),
            ("Expires", html! { @if waiting { (ui::time(publication.expires_at)) } @else { span.dim { "–" } } }),
        ]))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Publication ID", html! { code { (publication.publication_id) } }),
                ("Source", html! { (ui::humanize(&publication.source_kind)) }),
                ("Catalog", ui::hash(&publication.catalog_digest)),
                ("Release signature", ui::hash(&publication.verified_release_root)),
                ("Storage layout", ui::hash(&publication.topology_digest)),
                ("Required storage locations", html! { (publication.required_placement_count) }),
            ]))
        }
    };
    Ok(Page::new(title(&publication), body).action_if(
        waiting,
        ui::button_danger(
            "Cancel upload",
            &cx.action_href_with(
                "container-upload-cancel",
                &[("upload", &publication.publication_id)],
            ),
        ),
    ))
}

fn title(publication: &pb::ContainerPublication) -> String {
    if publication.target_tag.is_empty() {
        publication.repository.clone()
    } else {
        format!("{}:{}", publication.repository, publication.target_tag)
    }
}

fn state_label(state: &str) -> (Tone, &str) {
    match state {
        "preparing" => (Tone::Busy, "Uploading"),
        "committing" => (Tone::Busy, "Being published"),
        "ready" => (Tone::Good, "Published"),
        "aborted" => (Tone::Quiet, "Cancelled"),
        "failed" => (Tone::Bad, "Failed"),
        other => (Tone::Quiet, other),
    }
}

fn detail_href(cx: &Cx, id: &str) -> String {
    with_query(&cx.page_href("containers"), &[("upload", id)])
}

async fn load(cx: &Cx, id: &str) -> Result<pb::ContainerPublication, PageError> {
    if id.is_empty() {
        return Err(PageError::NotFound);
    }
    Ok(cx
        .svc
        .get_container_publication(
            cx.auth(),
            pb::GetContainerPublicationRequest {
                publication_id: id.to_string(),
                registry: cx.registry_slug()?.to_string(),
            },
        )
        .await?)
}

/// Stops an unfinished upload of a signed image.
pub(super) struct CancelUpload;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CancelUpload {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-upload-cancel",
            permission: "publish",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let publication = load(cx, values.get("upload")).await?;
        Ok(Form::new(
            format!("Cancel the upload of {}", title(&publication)),
            detail_href(cx, &publication.publication_id),
        )
        .field(Field::hidden("upload", publication.publication_id))
        .field(Field::hidden("version", publication.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let publication = load(cx, values.get("upload")).await?;
        let review = Review::direct(format!("cancel the upload of {}.", title(&publication)))
            .change(Change::remove("Upload", title(&publication)))
            .consequence("Whoever is uploading has to start again.")
            .consequence(
                "The space reserved for the image is freed. Published images aren't affected.",
            )
            .confirm("Cancel upload");
        Ok(if publication.state == "preparing" {
            review
        } else {
            review.blocker("This upload has already finished.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let registry = registry_slug(cx)?;
        cx.svc
            .abort_container_publication(
                cx.auth(),
                pb::AbortContainerPublicationRequest {
                    publication_id: values.get("upload").to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: confirmed.idempotency_key.clone(),
                },
            )
            .await
            .map_err(|error| match error {
                // The service hides uploads from everyone but their owner.
                RpcError::NotFound(_) => RpcError::PermissionDenied(format!(
                    "Only the account that started this upload to {registry} can cancel it. It expires by itself."
                )),
                other => other,
            })?;
        Ok(Receipt::done("Upload cancelled", view_href(cx, "uploads")))
    }
}
