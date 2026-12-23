//! Uploads that change what the registry serves, past and present.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::{Page, uploads};
use super::{count, size, tabs};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, with_query};
use crate::web::console::manage::form::{Errors, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop};

/// Filter values and their labels, in the order shown.
const STATES: &[(&str, &str)] = &[
    ("", "All"),
    ("preparing", "Uploading"),
    ("writing_pointers", "Publishing"),
    ("ready", "Live"),
    ("retired", "Replaced"),
    ("failed", "Failed"),
];

/// Files shown at once from a publication.
const FILES_PER_PAGE: usize = 50;

/// Shows the history, or one publication.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let id = cx.query.get("publication");
    if id.is_empty() {
        history(cx).await
    } else {
        detail(cx, id).await
    }
}

async fn history(cx: &Cx) -> Result<Page, PageError> {
    let state = cx.query.get("state");
    let response = cx
        .svc
        .list_registry_publications(
            cx.auth(),
            pb::ListRegistryPublicationsRequest {
                registry: cx.registry_slug()?.to_string(),
                state: state.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let newest = !cx.query.contains("page");
    let active = newest && response.publications.iter().any(is_open);
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("state", state), ("page", &response.next_page_token)]));
    let first = (!newest).then(|| cx.here_with(&[("state", state)]));

    let rows: Vec<_> = response
        .publications
        .iter()
        .map(|publication| {
            let (tone, label) = state_label(&publication.state);
            vec![
                html! {
                    a href=(cx.here_with(&[("publication", &publication.publication_id)])) { "Publication " (publication.ordinal) }
                },
                html! { (ui::badge(tone, label)) },
                ui::hash(&publication.default_commit),
                html! { (ui::time(publication.created_at)) },
                html! { (ui::time(publication.completed_at)) },
            ]
        })
        .collect();
    let empty = if state.is_empty() {
        ui::empty("No publications", None)
    } else {
        ui::empty(
            "No matching publications",
            Some(ui::button_secondary("Show all", &cx.here_with(&[]))),
        )
    };
    let table = ui::table(
        "Publications",
        &["Publication", "Status", "Commit", "Started", "Finished"],
        &rows,
        empty,
    );

    let uploader = uploads::registry_publication(cx).await?;
    let can_publish = cx.allows("publish");
    let page = Page::new(
        "Publications",
        html! {
            (ui::section("Publications", html! {
                (tabs(cx, "state", STATES))
                (ui::live("publications", active, table))
                (ui::pager(first.as_deref(), next.as_deref()))
            }))
            @if can_publish {
                details.technical #upload-release {
                    summary { "Upload release" }
                    (uploader.panel)
                    details.technical {
                        summary { "Start from manifest" }
                        p.dim { "Recovery only. Paste a prepared publication manifest JSON." }
                        (ui::button_secondary("Start from manifest", &cx.action_href("publication-start")))
                    }
                }
            }
        },
    )
    .action_if(
        can_publish,
        ui::button("Upload release", "#upload-release"),
    );
    Ok(uploader.allow_on(page))
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let publication = load(cx, id).await?;
    let (tone, label) = state_label(&publication.state);
    let verified = verified_count(&publication);
    let target = [("publication", publication.publication_id.as_str())];
    let status = html! {
        (viz::path("Publication progress", &stages(&publication)))
        (ui::facts(&[
            ("Status", ui::badge(tone, label)),
            ("Verified", html! { (verified) " / " (publication.objects.len()) }),
            ("Started", ui::time(publication.created_at)),
            ("Finished", ui::time(publication.completed_at)),
        ]))
    };
    let placements: Vec<_> = publication
        .placements
        .iter()
        .map(|placement| {
            vec![
                html! { (placement.name) },
                html! { (ui::status(&placement.state)) },
                html! { @if placement.required { "Required" } @else { "Async" } },
            ]
        })
        .collect();

    let body = html! {
        (ui::section("Progress", ui::live("publication-status", is_open(&publication), status)))
        (ui::section("Storage", ui::table(
            "Storage replicas", &["Replica", "Status", "Requirement"], &placements,
            html! { p.dim { "None" } },
        )))
        (ui::section("Files", files(cx, &publication)))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("ID", html! { code { (publication.publication_id) } }),
                ("Generation", html! { code { (publication.generation) } }),
                ("Commit", ui::hash(&publication.default_commit)),
                ("Manifest", ui::hash(&publication.manifest_digest)),
                ("Refs", ui::hash(&publication.refs_digest)),
                ("Parent", html! {
                    @if publication.parent_publication_id.is_empty() { span.dim { "None" } }
                    @else { a href=(cx.here_with(&[("publication", &publication.parent_publication_id)])) { "Previous" } }
                }),
            ]))
            @if publication.state == "ready" {
                p.dim { "Idempotent; repairs stale index." }
                (ui::button_secondary("Re-commit", &cx.action_href_with("publication-finish", &target)))
            }
        }
    };
    Ok(
        Page::new(format!("Publication {}", publication.ordinal), body)
            .action_if(
                can_cancel(&publication),
                ui::button_danger(
                    "Cancel publication",
                    &cx.action_href_with("publication-cancel", &target),
                ),
            )
            .action_if(
                can_finish(&publication) && publication.state != "ready",
                ui::button(
                    "Commit",
                    &cx.action_href_with("publication-finish", &target),
                ),
            ),
    )
}

fn files(cx: &Cx, publication: &pb::RegistryPublication) -> Html {
    let start = usize::try_from(cx.query.integer("from").unwrap_or_default()).unwrap_or_default();
    let rows: Vec<_> = publication
        .objects
        .iter()
        .skip(start)
        .take(FILES_PER_PAGE)
        .map(|object| {
            vec![
                html! { code { (object.path) } @if !object.media_type.is_empty() { small { (object.media_type) } } },
                html! { @if object.kind == "mutable_pointer" { "Pointer" } @else { "Immutable" } },
                html! { (size(u64::try_from(object.byte_size).unwrap_or_default())) },
                html! { @if object.verified { (ui::badge(Tone::Good, "Verified")) } @else { (ui::badge(Tone::Busy, "Pending")) } },
                ui::hash(&object.sha256),
            ]
        })
        .collect();
    let end = start.saturating_add(FILES_PER_PAGE);
    let id = publication.publication_id.as_str();
    let next = (end < publication.objects.len())
        .then(|| cx.here_with(&[("publication", id), ("from", &end.to_string())]));
    let first = (start > 0).then(|| cx.here_with(&[("publication", id)]));
    html! {
        @if publication.objects.len() > FILES_PER_PAGE {
            p.dim { (start + 1) "–" (end.min(publication.objects.len())) " of " (publication.objects.len()) }
        }
        (ui::table("Publication files", &["Path", "Kind", "Size", "Status", "SHA-256"], &rows,
            html! { p.dim { "None" } }))
        (ui::pager(first.as_deref(), next.as_deref()))
    }
}

fn stages(publication: &pb::RegistryPublication) -> Vec<Stop> {
    let total = publication.objects.len();
    let received = verified_count(publication);
    let stopped = publication.state == "failed";
    let live = matches!(publication.state.as_str(), "ready" | "retired");
    vec![
        Stop::new(
            "Upload",
            format!("{received} / {total}"),
            if received == total {
                Tone::Good
            } else if stopped {
                Tone::Bad
            } else {
                Tone::Busy
            },
        ),
        Stop::new(
            "Commit",
            if live {
                "Live"
            } else if stopped {
                "Failed"
            } else if publication.state == "writing_pointers" {
                "Publishing"
            } else {
                "Pending"
            },
            if live {
                Tone::Good
            } else if stopped {
                Tone::Bad
            } else {
                Tone::Quiet
            },
        ),
    ]
}

fn state_label(state: &str) -> (Tone, &str) {
    match state {
        "preparing" => (Tone::Busy, "Uploading"),
        "writing_pointers" => (Tone::Busy, "Publishing"),
        "ready" => (Tone::Good, "Live"),
        "retired" => (Tone::Quiet, "Replaced"),
        "failed" => (Tone::Bad, "Failed"),
        other => (Tone::Quiet, other),
    }
}

fn verified_count(publication: &pb::RegistryPublication) -> usize {
    publication
        .objects
        .iter()
        .filter(|object| object.verified)
        .count()
}

fn is_open(publication: &pb::RegistryPublication) -> bool {
    matches!(publication.state.as_str(), "preparing" | "writing_pointers")
}

/// Whether committing can succeed, or would safely repeat a finished commit.
fn can_finish(publication: &pb::RegistryPublication) -> bool {
    matches!(publication.state.as_str(), "writing_pointers" | "ready")
        || publication.state == "preparing"
            && !publication.objects.is_empty()
            && verified_count(publication) == publication.objects.len()
}

fn can_cancel(publication: &pb::RegistryPublication) -> bool {
    is_open(publication)
}

async fn load(cx: &Cx, id: &str) -> Result<pb::RegistryPublication, PageError> {
    if id.is_empty() {
        return Err(PageError::NotFound);
    }
    let publication = cx
        .svc
        .get_registry_publication(
            cx.auth(),
            pb::GetRegistryPublicationRequest {
                publication_id: id.to_string(),
            },
        )
        .await?;
    // Publication IDs are global, so a link must not cross registries.
    if publication.registry == cx.registry_slug()? {
        Ok(publication)
    } else {
        Err(PageError::NotFound)
    }
}

/// Returns the publication that visitors see, or an empty string before the
/// first one. A new publication must name it as its parent.
async fn live_publication(cx: &Cx) -> Result<String, PageError> {
    let response = cx
        .svc
        .list_registry_publications(
            cx.auth(),
            pb::ListRegistryPublicationsRequest {
                registry: cx.registry_slug()?.to_string(),
                state: "ready".to_string(),
                page_size: 1,
                page_token: String::new(),
            },
        )
        .await?;
    Ok(response
        .publications
        .into_iter()
        .next()
        .map(|publication| publication.publication_id)
        .unwrap_or_default())
}

fn detail_href(cx: &Cx, id: &str) -> String {
    with_query(&cx.page_href("publish-history"), &[("publication", id)])
}

/// Starts an upload from a manifest prepared elsewhere.
pub(super) struct BeginPublication;

impl BeginPublication {
    fn read(
        values: &Values,
        registry: &str,
    ) -> Result<pb::BeginRegistryPublicationRequest, String> {
        let mut request: pb::BeginRegistryPublicationRequest =
            serde_json::from_str(values.raw("manifest"))
                .map_err(|error| format!("Invalid manifest JSON at line {}.", error.line()))?;
        if request.registry.is_empty() {
            request.registry = registry.to_string();
        }
        if request.registry != registry {
            return Err(format!(
                "Manifest targets {}, expected {registry}.",
                request.registry
            ));
        }
        if request.objects.is_empty() {
            return Err("Manifest contains no objects.".into());
        }
        // Visitors switch over when these files are replaced.
        if !request
            .objects
            .iter()
            .any(|object| object.kind == "mutable_pointer")
        {
            return Err("Manifest must include mutable_pointer entries (e.g. info/refs).".into());
        }
        Ok(request)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for BeginPublication {
    fn meta(&self) -> Meta {
        Meta {
            key: "publication-start",
            permission: "publish",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(
            Form::new("Start from manifest", cx.page_href("publish-history")).field(
                Field::code("manifest", "Manifest", 16)
                    .hint("JSON listing paths, sizes, and SHA-256 digests.")
                    .required(),
            ),
        )
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        if values.get("manifest").is_empty() {
            return Ok(Errors::new());
        }
        Ok(match Self::read(values, cx.registry_slug()?) {
            Ok(_) => Errors::new(),
            Err(message) => Errors::from([("manifest".to_string(), message)]),
        })
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let request = Self::read(values, cx.registry_slug()?)
            .map_err(|message| ActionError::field("manifest", message))?;
        let bytes = request.objects.iter().fold(0_u64, |total, object| {
            total.saturating_add(u64::try_from(object.byte_size).unwrap_or_default())
        });
        let files = u64::try_from(request.objects.len()).unwrap_or(u64::MAX);
        let outdated = request.parent_publication_id != live_publication(cx).await?;
        let review = Review::direct("start publication upload session.")
            .change(Change::add(
                "Objects",
                format!("{}, {}", count(files, "file", "files"), size(bytes)),
            ))
            .change(Change::add("Commit", request.default_commit))
            .consequence("Live catalog does not change until commit.")
            .confirm("Start upload");
        Ok(if outdated {
            review.blocker("Parent publication is stale. Regenerate manifest with apr.")
        } else {
            review
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let registry = cx
            .registry_slug()
            .map_err(|_| RpcError::not_found("registry"))?;
        let request = Self::read(values, registry).map_err(RpcError::InvalidArgument)?;
        let publication = cx
            .svc
            .begin_registry_publication(cx.auth(), request)
            .await?;
        Ok(Receipt::done(
            "Upload session started",
            detail_href(cx, &publication.publication_id),
        ))
    }
}

/// Switches visitors to a fully uploaded publication.
pub(super) struct FinishPublication;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for FinishPublication {
    fn meta(&self) -> Meta {
        Meta {
            key: "publication-finish",
            permission: "publish",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let publication = load(cx, values.get("publication")).await?;
        Ok(Form::new(
            format!("Commit publication {}", publication.ordinal),
            detail_href(cx, &publication.publication_id),
        )
        .field(Field::hidden("publication", publication.publication_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let publication = load(cx, values.get("publication")).await?;
        let current = cx.registry().await?.last_indexed_commit;
        let review = Review::direct(format!("commit publication {}.", publication.ordinal))
            .changes([Change::update(
                "Live commit",
                current,
                publication.default_commit.clone(),
            )])
            .consequence("Clients receive the new release on next update check.")
            .confirm("Commit");
        Ok(if can_finish(&publication) {
            review
        } else {
            review.blocker("Publication is incomplete, cancelled, or replaced.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let publication = cx
            .svc
            .commit_registry_publication(
                cx.auth(),
                pb::CommitRegistryPublicationRequest {
                    publication_id: values.get("publication").to_string(),
                },
            )
            .await?;
        Ok(Receipt::done(
            "Publication finished",
            detail_href(cx, &publication.publication_id),
        ))
    }
}

/// Stops an unfinished publication.
pub(super) struct CancelPublication;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CancelPublication {
    fn meta(&self) -> Meta {
        Meta {
            key: "publication-cancel",
            permission: "publish",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let publication = load(cx, values.get("publication")).await?;
        Ok(Form::new(
            format!("Cancel publication {}", publication.ordinal),
            detail_href(cx, &publication.publication_id),
        )
        .field(Field::hidden("publication", publication.publication_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let publication = load(cx, values.get("publication")).await?;
        let mut review = Review::direct(format!("cancel publication {}.", publication.ordinal))
            .change(Change::remove(
                "Upload session",
                format!(
                    "{} / {} verified",
                    verified_count(&publication),
                    publication.objects.len()
                ),
            ))
            .consequence("Active uploads fail; uploader must restart.")
            .consequence("Live catalog is unchanged.")
            .confirm("Cancel publication");
        if publication.state == "writing_pointers" {
            review = review.warning(
                "Pointer switch in progress; cancelling may leave storage replicas inconsistent until next publish.",
            );
        }
        Ok(if can_cancel(&publication) {
            review
        } else {
            review.blocker("Publication already finished.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .abort_registry_publication(
                cx.auth(),
                pb::AbortRegistryPublicationRequest {
                    publication_id: values.get("publication").to_string(),
                },
            )
            .await?;
        Ok(Receipt::done(
            "Publication cancelled",
            cx.page_href("publish-history"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publication(state: &str, verified: &[bool]) -> pb::RegistryPublication {
        pb::RegistryPublication {
            state: state.into(),
            objects: verified
                .iter()
                .map(|verified| pb::RegistryPublicationObject {
                    verified: *verified,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn finishing_requires_every_file_unless_the_switch_already_began() {
        assert!(can_finish(&publication("preparing", &[true, true])));
        assert!(can_finish(&publication("writing_pointers", &[true, false])));
        assert!(!can_finish(&publication("preparing", &[true, false])));
        assert!(!can_finish(&publication("preparing", &[])));
        assert!(!can_finish(&publication("failed", &[true])));
        // Repeating a finished commit repairs an index that lagged behind.
        assert!(can_finish(&publication("ready", &[true])));
    }

    #[test]
    fn manifests_for_another_registry_are_refused() {
        let read = |json: &str| {
            let mut values = Values::default();
            values.set("manifest", json);
            BeginPublication::read(&values, "acme/tools")
        };

        assert!(read("not json").is_err());
        assert!(read(r#"{"registry":"other/one","objects":[{"path":"a"}]}"#).is_err());
        assert!(read(r#"{"objects":[]}"#).is_err());

        assert!(read(r#"{"objects":[{"path":"a","kind":"immutable"}]}"#).is_err());

        let accepted = read(r#"{"objects":[{"path":"a","kind":"mutable_pointer"}]}"#);
        assert_eq!(accepted.map(|it| it.registry), Ok("acme/tools".to_string()));
    }
}
