//! Releases that are prepared and uploaded, but not yet visible to anyone.

use std::collections::BTreeSet;

use aos_hub_api as pb;
use aos_registry_format::staging::wire::encode_revision;
use aos_registry_format::staging::{StageObject, StageRevision};
use maud::{Html, html};

use super::super::Page;
use super::candidate::{
    compare, kind_label, read_candidate, read_revision, resume_command, summarize_kinds,
};
use super::{count, size};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop};

/// Files shown at once from a release's inventory.
const FILES_PER_PAGE: usize = 50;

/// Shows every staged release, or one of them.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let stage = cx.query.get("stage");
    if stage.is_empty() {
        list(cx).await
    } else {
        detail(cx, stage).await
    }
}

async fn list(cx: &Cx) -> Result<Page, PageError> {
    let response = cx
        .svc
        .list_staged_releases(
            cx.auth(),
            pb::ListStagedReleasesRequest {
                registry: cx.registry_slug()?.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let newest = !cx.query.contains("page");
    let active = newest && response.stages.iter().any(is_active);
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = (!newest).then(|| cx.here_with(&[]));

    let rows: Vec<_> = response
        .stages
        .iter()
        .map(|stage| {
            let (tone, state) = state_label(&stage.state);
            vec![
                html! {
                    a href=(cx.here_with(&[("stage", &stage.stage_id)])) { (stage.release_id) }
                    small { "Revision " (stage.revision) " from " (stage.source_branch) }
                },
                html! { (ui::badge(tone, state)) },
                upload_progress(stage),
                html! { (count(stage.object_count, "file", "files")) small { (size(stage.total_bytes)) } },
                html! { (ui::time(stage.updated_at)) },
            ]
        })
        .collect();
    let table = ui::table(
        "Staged releases",
        &["Release", "Status", "Uploaded", "Contents", "Updated"],
        &rows,
        ui::empty(
            "Nothing is staged",
            "Run apr release with the --stage option to upload a release here first. You can check it, then release it when you're ready.",
            None,
        ),
    );
    Ok(Page::new("Staged releases", html! {
        (ui::live("stages", active, table))
        (ui::pager(first.as_deref(), next.as_deref()))
        details.technical {
            summary { "Add a release by hand" }
            p { "Release tools normally do this for you. Use it to recover a release from the stage.json file that " code { "apr" } " wrote." }
            (ui::button_secondary("Add from stage.json", &cx.action_href("stage-save")))
        }
    })
    .lead("Staging uploads a complete release without publishing it, so you can check exactly what will go out."))
}

async fn detail(cx: &Cx, stage_id: &str) -> Result<Page, PageError> {
    let stage = load(cx, stage_id).await?;
    let here = [("stage", stage_id)];
    let revision = match read_revision(&stage) {
        Ok(revision) => revision,
        Err(message) => {
            return Ok(Page::new(
                stage.release_id.clone(),
                ui::note(
                    Tone::Bad,
                    "This staged release can't be shown safely",
                    html! { p { (message) } p { a href=(cx.here_with(&[])) { "All staged releases" } } },
                ),
            ));
        }
    };
    let obstacle = release_obstacle(&stage);
    let (tone, state) = state_label(&stage.state);
    let slug = cx.registry_slug()?;
    let missing: BTreeSet<&str> = stage.missing_paths.iter().map(String::as_str).collect();
    let needs_command_line = missing.iter().any(|path| path.starts_with("oci/blobs/"));

    let status = html! {
        (viz::path("From preparation to release", &release_path(&stage)))
        (ui::facts(&[
            ("Status", ui::badge(tone, state)),
            ("Uploaded", upload_progress(&stage)),
            ("Checked", html! { (size(stage.verified_bytes)) " of " (size(stage.total_bytes)) " verified against their fingerprints" }),
            ("Updated", ui::time(stage.updated_at)),
        ]))
        @if let Some(obstacle) = &obstacle { p { (obstacle) } }
    };
    let resumable = can_edit(&stage) && !missing.is_empty();
    let body = html! {
        (ui::section("Progress", "", ui::live("stage-status", is_active(&stage), status)))
        @if stage.state == "released" {
            (ui::note(Tone::Good, "This release is public", html! {
                p {
                    a href=(format!("/{slug}/-/releases/{}", stage.release_id)) { "Open the release" } " or "
                    a href=(format!("/{slug}/-/channels")) { "see which channels offer it" } "."
                }
            }))
        }
        @if resumable {
            (ui::section("Finish uploading", if needs_command_line {
                "Container image data can be uploaded only from the command line. Run this where you prepared the release."
            } else {
                "Run this where you prepared the release. It uploads only what's missing."
            }, html! {
                (ui::copyable(&resume_command(&revision)))
                p.dim { "Replace " code { "YOUR-CONFIGURED-REGISTRY" } " with the name you gave this registry in your local " code { "apr" } " configuration." }
                @if !stage.publication_id.is_empty() {
                    p { a href=(publication_href(cx, &stage.publication_id)) { "See the upload session" } }
                }
            }))
        }
        (ui::section("Source", "Where the release was built from.", ui::facts(&[
            ("Release", html! { (revision.release_id) }),
            ("Branch", html! { (revision.source_branch) }),
            ("Commit", ui::hash(&revision.commit)),
            ("Revision", html! { (revision.revision) }),
            ("Contents fingerprint", ui::hash(&revision.inventory_digest)),
            ("Container image", html! {
                @if let Some(container) = &revision.container { (container.repository) } @else { span.dim { "None" } }
            }),
        ])))
        (ui::section("Contents", &summarize_kinds(&revision.inventory), inventory(cx, stage_id, &revision.inventory, &missing)))
    };
    let mut page = Page::new(format!("Release {}", stage.release_id), body)
        .lead("Only people who can publish see this until you release it.");
    if can_edit(&stage) {
        page = page
            .action(ui::button_secondary(
                "Replace",
                &cx.action_href_with("stage-save", &here),
            ))
            .action(ui::button_danger(
                "Discard",
                &cx.action_href_with("stage-discard", &here),
            ));
    }
    if can_release(&stage) {
        let label = if stage.state == "releasing" {
            "Finish releasing"
        } else {
            "Release"
        };
        page = page.action(ui::button(
            label,
            &cx.action_href_with("stage-release", &here),
        ));
    }
    Ok(page)
}

fn publication_href(cx: &Cx, id: &str) -> String {
    crate::web::console::manage::cx::with_query(
        &cx.page_href("publish-history"),
        &[("publication", id)],
    )
}

fn release_path(stage: &pb::StagedRelease) -> Vec<Stop> {
    let uploaded = stage.missing_paths.is_empty() && stage.missing_object_count == 0;
    let released = stage.state == "released";
    vec![
        Stop::new("Prepared", &stage.release_id, Tone::Good),
        Stop::new(
            "Uploaded",
            format!("{}%", progress_percent(stage)),
            if uploaded { Tone::Good } else { Tone::Busy },
        ),
        if released {
            Stop::new("Released", "Public", Tone::Good)
        } else if stage.state == "discarded" {
            Stop::new("Released", "Discarded", Tone::Quiet)
        } else if stage.state == "releasing" {
            Stop::new("Released", "In progress", Tone::Busy)
        } else {
            Stop::new("Released", "Not yet", Tone::Quiet)
        },
    ]
}

fn inventory(cx: &Cx, stage_id: &str, inventory: &[StageObject], missing: &BTreeSet<&str>) -> Html {
    let query = cx.query.get("find");
    let start = usize::try_from(cx.query.integer("from").unwrap_or_default()).unwrap_or_default();
    let matches: Vec<_> = inventory
        .iter()
        .filter(|object| matches_query(object, query))
        .collect();
    let rows: Vec<_> = matches
        .iter()
        .skip(start)
        .take(FILES_PER_PAGE)
        .map(|object| {
            vec![
                html! { code { (object.path) } },
                html! { (kind_label(&object.kind)) },
                html! { (size(object.byte_size)) },
                html! {
                    @if missing.contains(object.path.as_str()) { (ui::badge(Tone::Busy, "Still needed")) }
                    @else { (ui::badge(Tone::Good, "Uploaded")) }
                },
                ui::hash(&object.sha256),
            ]
        })
        .collect();

    let next_start = start.saturating_add(FILES_PER_PAGE);
    let next = (next_start < matches.len()).then(|| {
        cx.here_with(&[
            ("stage", stage_id),
            ("find", query),
            ("from", &next_start.to_string()),
        ])
    });
    let first = (start > 0).then(|| cx.here_with(&[("stage", stage_id), ("find", query)]));
    html! {
        form.filter method="get" {
            input type="hidden" name="stage" value=(stage_id);
            label for="stage-find" { span.sr-only { "Find files by name or type" } }
            input.input id="stage-find" type="search" name="find" value=(query) placeholder="Find files by name or type";
            " " button.button.secondary type="submit" { "Find" }
        }
        @if matches.len() > FILES_PER_PAGE {
            p.dim { "Files " (start + 1) " to " (next_start.min(matches.len())) " of " (matches.len()) }
        }
        (ui::table("Files in this release", &["File", "Type", "Size", "Status", "SHA-256"], &rows,
            ui::empty("No files match", "Try part of a file name, or a type such as package.", None)))
        (ui::pager(first.as_deref(), next.as_deref()))
    }
}

fn matches_query(object: &StageObject, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    query.is_empty()
        || object.path.to_lowercase().contains(&query)
        || kind_label(&object.kind).to_lowercase().contains(&query)
}

fn state_label(state: &str) -> (Tone, &str) {
    match state {
        "draft" => (Tone::Busy, "Waiting for files"),
        "ready" => (Tone::Good, "Ready to release"),
        "releasing" => (Tone::Busy, "Being released"),
        "released" => (Tone::Good, "Released"),
        "discarded" => (Tone::Quiet, "Discarded"),
        other => (Tone::Quiet, other),
    }
}

fn is_active(stage: &pb::StagedRelease) -> bool {
    matches!(stage.state.as_str(), "draft" | "releasing")
}

fn can_edit(stage: &pb::StagedRelease) -> bool {
    matches!(stage.state.as_str(), "draft" | "ready")
}

fn is_complete(stage: &pb::StagedRelease) -> bool {
    stage.missing_paths.is_empty() && stage.missing_object_count == 0
}

fn can_release(stage: &pb::StagedRelease) -> bool {
    release_obstacle(stage).is_none() && matches!(stage.state.as_str(), "ready" | "releasing")
}

/// Explains why an unreleased stage can't be released yet.
fn release_obstacle(stage: &pb::StagedRelease) -> Option<String> {
    if !matches!(stage.state.as_str(), "draft" | "ready" | "releasing") {
        return None;
    }
    if stage.publication_id.is_empty() {
        return Some("No upload session is connected yet. Continue the release from the command line to start one.".to_string());
    }
    // A release that already started finishes from its verified files.
    if stage.state == "releasing" {
        return None;
    }
    if !is_complete(stage) {
        let missing = u64::try_from(stage.missing_paths.len())
            .unwrap_or(u64::MAX)
            .max(stage.missing_object_count);
        return Some(format!(
            "{} to be uploaded before you can release this.",
            count(missing, "file still needs", "files still need")
        ));
    }
    (stage.state == "draft").then(|| "The Hub is still checking the uploaded files.".to_string())
}

fn progress_percent(stage: &pb::StagedRelease) -> u64 {
    if stage.total_bytes == 0 {
        return if is_complete(stage) { 100 } else { 0 };
    }
    let uploaded = u128::from(stage.uploaded_bytes.min(stage.total_bytes));
    u64::try_from(uploaded * 100 / u128::from(stage.total_bytes)).unwrap_or(100)
}

fn upload_progress(stage: &pb::StagedRelease) -> Html {
    let percent = progress_percent(stage);
    html! {
        progress max="100" value=(percent) aria-label="Uploaded" {}
        small { (percent) "%, " (size(stage.uploaded_bytes.min(stage.total_bytes))) " of " (size(stage.total_bytes)) }
    }
}

async fn load(cx: &Cx, stage_id: &str) -> Result<pb::StagedRelease, PageError> {
    if stage_id.is_empty() {
        return Err(PageError::NotFound);
    }
    Ok(cx
        .svc
        .get_staged_release(
            cx.auth(),
            pb::GetStagedReleaseRequest {
                registry: cx.registry_slug()?.to_string(),
                stage_id: stage_id.to_string(),
            },
        )
        .await?)
}

/// Adds a staged release, or replaces its contents with the next revision.
pub(super) struct SaveStage;

impl SaveStage {
    async fn current(cx: &Cx, values: &Values) -> Result<Option<StageRevision>, PageError> {
        let Some(stage_id) = values.optional("stage") else {
            return Ok(None);
        };
        let stage = load(cx, &stage_id).await?;
        read_revision(&stage)
            .map(Some)
            .map_err(|message| PageError::Rpc(RpcError::FailedPrecondition(message)))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SaveStage {
    fn meta(&self) -> Meta {
        Meta {
            key: "stage-save",
            permission: "publish",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let stage_id = values.optional("stage");
        let connected = match &stage_id {
            Some(id) => load(cx, id).await?.publication_id,
            None => String::new(),
        };
        let sessions = open_sessions(cx, &connected).await?;
        let title = if stage_id.is_some() {
            "Replace a staged release"
        } else {
            "Add a staged release"
        };
        Ok(Form::new(title, cx.page_href("staged-releases"))
            .intro("Nothing becomes public. You release it in a separate step.")
            .step(
                Step::new("Description")
                    .field(Field::hidden("stage", stage_id.unwrap_or_default()))
                    .field(
                        Field::code("candidate", "Contents of stage.json", 14)
                            .hint("Find this file in the staging directory that apr printed when it prepared the release.")
                            .help("The file lists every file in the release with its size and fingerprint. It contains no secrets. For releases with thousands of files, use apr instead, because browsers can't submit files that large here.")
                            .required(),
                    ),
            )
            .step(
                Step::new("Upload session")
                    .about("An upload session receives the release's files.")
                    .field(
                        Field::select("session", "Which upload session holds the files?", sessions)
                            .value(connected),
                    ),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let candidate = values.raw("candidate");
        if candidate.trim().is_empty() {
            return Ok(Errors::new());
        }
        let current = Self::current(cx, values).await?;
        Ok(
            match read_candidate(candidate, cx.registry_slug()?, current.as_ref()) {
                Ok(_) => Errors::new(),
                Err(message) => Errors::from([("candidate".to_string(), message)]),
            },
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let current = Self::current(cx, values).await?;
        let desired = read_candidate(
            values.raw("candidate"),
            cx.registry_slug()?,
            current.as_ref(),
        )
        .map_err(|message| ActionError::field("candidate", message))?;
        let files = u64::try_from(desired.inventory.len()).unwrap_or(u64::MAX);
        let bytes = desired.inventory.iter().fold(0_u64, |total, object| {
            total.saturating_add(object.byte_size)
        });

        let review = match &current {
            None => Review::direct(format!("stage release {}.", desired.release_id))
                .change(Change::add("Release", desired.release_id.clone()))
                .change(Change::add("Branch", desired.source_branch.clone()))
                .change(Change::add(
                    "Contents",
                    format!("{}, {}", count(files, "file", "files"), size(bytes)),
                ))
                .confirm("Stage release"),
            Some(current) => {
                let (added, changed, removed) = compare(&current.inventory, &desired.inventory);
                Review::direct(format!(
                    "replace the staged release {}.",
                    current.release_id
                ))
                .changes([
                    Change::update(
                        "Release",
                        current.release_id.clone(),
                        desired.release_id.clone(),
                    ),
                    Change::update("Commit", current.commit.clone(), desired.commit.clone()),
                    Change::update(
                        "Revision",
                        current.revision.to_string(),
                        desired.revision.to_string(),
                    ),
                    (added > 0).then(|| Change::add("New files", count(added, "file", "files"))),
                    (changed > 0)
                        .then(|| Change::add("Changed files", count(changed, "file", "files"))),
                    (removed > 0)
                        .then(|| Change::remove("Removed files", count(removed, "file", "files"))),
                ])
                .consequence("Files that both revisions share don't have to be uploaded again.")
                .confirm("Replace")
            }
        };
        Ok(review.consequence("Visitors don't see it until you release it."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let registry = cx.registry_slug().map_err(into_rpc)?;
        let current = Self::current(cx, values).await.map_err(into_rpc)?;
        let desired = read_candidate(values.raw("candidate"), registry, current.as_ref())
            .map_err(RpcError::FailedPrecondition)?;
        let stage = cx
            .svc
            .upsert_staged_release(
                cx.auth(),
                pb::UpsertStagedReleaseRequest {
                    registry: registry.to_string(),
                    revision_json: String::new(),
                    revision_gzip: encode_revision(&desired).map_err(RpcError::internal)?,
                    expected_revision: current.map_or(0, |revision| revision.revision),
                    publication_id: values.get("session").to_string(),
                },
            )
            .await?;
        Ok(Receipt::done(
            "Release staged",
            stage_href(cx, &stage.stage_id),
        ))
    }
}

fn into_rpc(error: PageError) -> RpcError {
    match error {
        PageError::Rpc(error) => error,
        PageError::NotFound => RpcError::NotFound("staged release".into()),
        PageError::Denied(permission) => RpcError::PermissionDenied(permission.into()),
    }
}

fn stage_href(cx: &Cx, id: &str) -> String {
    crate::web::console::manage::cx::with_query(&cx.page_href("staged-releases"), &[("stage", id)])
}

/// Lists upload sessions that can still receive files, plus the one in use.
async fn open_sessions(cx: &Cx, connected: &str) -> Result<Vec<Choice>, PageError> {
    let response = cx
        .svc
        .list_registry_publications(
            cx.auth(),
            pb::ListRegistryPublicationsRequest {
                registry: cx.registry_slug()?.to_string(),
                state: "preparing".to_string(),
                page_size: PAGE_SIZE,
                page_token: String::new(),
            },
        )
        .await?;
    let now = aos_hub_model::clock::now_unix_secs();
    let mut choices = vec![Choice::new("", "None yet, connect one later")];
    if !connected.is_empty()
        && !response
            .publications
            .iter()
            .any(|publication| publication.publication_id == connected)
    {
        choices.push(Choice::new(connected, "The one in use now"));
    }
    choices.extend(response.publications.into_iter().map(|publication| {
        let label = format!(
            "Number {}, started {}",
            publication.ordinal,
            ui::relative(publication.created_at, now)
        );
        Choice::new(publication.publication_id, label)
    }));
    Ok(choices)
}

/// Makes a staged release public.
pub(super) struct ReleaseStage;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ReleaseStage {
    fn meta(&self) -> Meta {
        Meta {
            key: "stage-release",
            permission: "publish",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let stage = load(cx, values.get("stage")).await?;
        // The reviewed revision travels with the form, so a replacement made
        // in the meantime can't be released unseen.
        Ok(Form::new(
            format!("Release {}", stage.release_id),
            stage_href(cx, &stage.stage_id),
        )
        .field(Field::hidden("stage", stage.stage_id))
        .field(Field::hidden("revision", stage.revision.to_string()))
        .field(Field::hidden("release", stage.release_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let stage = load(cx, values.get("stage")).await?;
        let revision = read_revision(&stage)
            .map_err(|message| PageError::Rpc(RpcError::FailedPrecondition(message)))?;
        let mut review = Review::direct(format!("make release {} public.", stage.release_id))
            .change(Change::add("Release", stage.release_id.clone()))
            .change(Change::add("Built from", format!("{} at {}", revision.source_branch, revision.commit)))
            .change(Change::add("Contents", summarize_kinds(&revision.inventory)))
            .consequence("Everyone who can see this registry can install it right away.")
            .consequence("Channels stay where they are. Machines that follow a channel get this release only after you move the channel to it.")
            .consequence("A release can't be changed once it's public. To correct it, publish a newer one.")
            .confirm("Release now");
        if stage.revision.to_string() != values.get("revision") {
            review = review.blocker("Someone replaced this staged release after you opened it. Go back and look at the new contents first.");
        } else if !can_release(&stage) {
            review = review.blocker(
                release_obstacle(&stage)
                    .unwrap_or_else(|| "This staged release is already finished.".to_string()),
            );
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let registry = cx.registry_slug().map_err(into_rpc)?.to_string();
        let stage = cx
            .svc
            .finalize_staged_release(
                cx.auth(),
                pb::FinalizeStagedReleaseRequest {
                    registry,
                    stage_id: values.get("stage").to_string(),
                    expected_revision: reviewed_revision(values)?,
                    release_id: values.get("release").to_string(),
                },
            )
            .await?;
        let message = if stage.state == "released" {
            format!("Release {} is public", stage.release_id)
        } else {
            format!("Release {} is being published", stage.release_id)
        };
        Ok(Receipt::done(message, stage_href(cx, &stage.stage_id)))
    }
}

fn reviewed_revision(values: &Values) -> Result<u64, RpcError> {
    values
        .get("revision")
        .parse()
        .map_err(|_| RpcError::invalid("the reviewed revision is missing"))
}

/// Abandons a staged release.
pub(super) struct DiscardStage;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DiscardStage {
    fn meta(&self) -> Meta {
        Meta {
            key: "stage-discard",
            permission: "publish",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let stage = load(cx, values.get("stage")).await?;
        Ok(Form::new(
            format!("Discard staged release {}", stage.release_id),
            stage_href(cx, &stage.stage_id),
        )
        .field(Field::hidden("stage", stage.stage_id))
        .field(Field::hidden("revision", stage.revision.to_string())))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let stage = load(cx, values.get("stage")).await?;
        let review = Review::direct(format!("discard the staged release {}.", stage.release_id))
            .change(Change::remove(
                "Staged release",
                format!(
                    "{}, {} uploaded",
                    stage.release_id,
                    size(stage.uploaded_bytes)
                ),
            ))
            .consequence("This can't be undone. To publish it later, you'd have to stage it again.")
            .consequence("Public releases and channels aren't affected.")
            .confirm("Discard");
        Ok(if can_edit(&stage) {
            review
        } else {
            review.blocker("This staged release was already released or discarded.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let registry = cx.registry_slug().map_err(into_rpc)?.to_string();
        cx.svc
            .discard_staged_release(
                cx.auth(),
                pb::DiscardStagedReleaseRequest {
                    registry,
                    stage_id: values.get("stage").to_string(),
                    expected_revision: reviewed_revision(values)?,
                },
            )
            .await?;
        Ok(Receipt::done(
            "Staged release discarded",
            cx.page_href("staged-releases"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(state: &str, publication: &str, missing: u64) -> pb::StagedRelease {
        pb::StagedRelease {
            state: state.into(),
            publication_id: publication.into(),
            missing_object_count: missing,
            total_bytes: 200,
            uploaded_bytes: 50,
            ..Default::default()
        }
    }

    #[test]
    fn a_release_waits_for_a_session_and_every_file() {
        assert!(can_release(&stage("ready", "p", 0)));
        assert!(can_release(&stage("releasing", "p", 3)));
        assert!(!can_release(&stage("ready", "", 0)));
        assert!(!can_release(&stage("ready", "p", 1)));
        assert!(!can_release(&stage("released", "p", 0)));

        let obstacle = release_obstacle(&stage("draft", "p", 1));
        assert!(obstacle.is_some_and(|text| text.starts_with("1 file still")));
    }

    #[test]
    fn progress_is_bounded_and_defined_for_empty_releases() {
        assert_eq!(progress_percent(&stage("draft", "p", 1)), 25);
        assert_eq!(progress_percent(&pb::StagedRelease::default()), 100);
        let overshoot = pb::StagedRelease {
            total_bytes: 1,
            uploaded_bytes: u64::MAX,
            ..Default::default()
        };
        assert_eq!(progress_percent(&overshoot), 100);
    }
}
