//! Browser uploads, embedded in the pages whose resource they add to.
//!
//! The browser streams files with a small WebAssembly engine. Everything
//! around it is ordinary markup, so the host page stays readable without it.
//!
//! The markup is a contract with `static_assets/upload.js`:
//!
//! ```text
//! [data-upload="cache|registry"]   the panel, with its target and engine files
//!   [data-upload-app]              hidden until the script has started
//!     [data-part="<name>"]         one place the script fills in
//!     [data-do="<name>"]           one button the script handles
//!   [data-upload-message]          why the panel cannot be used, if it cannot
//!   details[data-upload-cli]       the same task from the command line
//! ```

use maud::{Html, html};

use aos_hub_api as pb;

use super::Page;
use crate::web::assets;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// An upload panel together with what its page must allow.
pub(crate) struct Uploader {
    /// The panel's markup.
    pub(crate) panel: Html,
    /// Storage origins the browser sends file data to directly.
    pub(crate) connect_origins: Vec<String>,
}

impl Uploader {
    /// Permits on `page` what the upload engine needs.
    ///
    /// The caller still places [`Uploader::panel`] in the page's content.
    pub(crate) fn allow_on(&self, mut page: Page) -> Page {
        page.connect_origins.clone_from(&self.connect_origins);
        page.wasm = true;
        page
    }

    /// A panel for viewers who may look but not add anything.
    fn unavailable(panel: Html) -> Self {
        Self {
            panel,
            connect_origins: Vec::new(),
        }
    }
}

/// What one upload panel is about.
struct Panel<'a> {
    /// `cache` or `registry`, which selects the script's workflow.
    kind: &'static str,
    /// Identifier the engine sends to the Hub.
    target: &'a str,
    /// Name shown to people.
    name: &'a str,
    title: &'static str,
    about: &'static str,
    command_about: &'static str,
    command: String,
    app: Html,
    /// Shown after the upload, to say what to do with the result.
    next: Html,
}

/// Builds the panel that adds objects to the current binary cache.
///
/// Viewers without permission to configure the cache get an empty panel.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn cache_objects(cx: &Cx) -> Result<Uploader, PageError> {
    if !cx.allows("registry.configure") {
        return Ok(Uploader::unavailable(html! {}));
    }
    let cache = cx.cache().await?;
    let connect_origins = cx.svc.cache_upload_origins(&cache.stable_id).await?;

    // A cache without a public address can still be filled from here, so a
    // missing one only changes the example command.
    let address = cx
        .svc
        .cache_public_address(&cache.stable_id)
        .await?
        .unwrap_or_else(|| "<cache address>".into());
    let reload = cx.here_with(&[]);

    let panel = render(
        cx,
        &Panel {
            kind: "cache",
            target: &cache.stable_id,
            name: &cache.name,
            title: "Add files",
            about: "Upload Nix packages you exported earlier. Each package is two files: an archive (.nar, .nar.zst or .nar.xz) and a .narinfo file that describes it.",
            command_about: "This builds, compresses, signs and uploads a package together with everything it needs. Use it unless you already have exported files.",
            command: format!("aos cache push --to {address} <store path or package>"),
            app: cache_app(),
            next: html! {
                p { "The list above is updated by a regular scan, so new packages can take up to 15 minutes to show. "
                    "Nix can already download a package from this cache's address once both of its files are stored." }
                div.form-actions {
                    a.button href=(reload) { "Refresh the list" }
                }
            },
        },
    );
    Ok(Uploader {
        panel,
        connect_origins,
    })
}

/// Builds the panel that publishes files to the current registry.
///
/// Viewers without permission to publish get an empty panel.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn registry_publication(cx: &Cx) -> Result<Uploader, PageError> {
    if !cx.allows("publish") {
        return Ok(Uploader::unavailable(html! {}));
    }
    let registry = cx.registry().await?;
    let connect_origins = cx.svc.registry_upload_origins(&registry.slug).await?;
    let unfinished = unfinished_publications(cx, &registry.slug).await?;

    let panel = render(
        cx,
        &Panel {
            kind: "registry",
            target: &registry.slug,
            name: &registry.slug,
            title: "Publish from this browser",
            about: "Upload a registry folder that you prepared with the apr tool. Visitors keep seeing the current version until every file is stored and you choose Publish.",
            command_about: "Uploads and publishes the prepared folder in one step, which also suits CI.",
            command: format!(
                "aos hub registry publish upload {} --root <prepared folder> --hub {}",
                registry.slug,
                cx.deps.external_url.trim_end_matches('/')
            ),
            app: registry_app(&unfinished),
            next: html! {
                p { "The Hub now reads the new version and updates the catalog. If something in it can't be read, the registry's overview says what." }
                div.form-actions {
                    a.button href=(cx.route.base_path) { "Go to the registry" }
                    a.button.secondary href=(cx.here_with(&[])) { "Show the updated history" }
                }
            },
        },
    );
    Ok(Uploader {
        panel,
        connect_origins,
    })
}

/// Lists publications that were started but neither published nor cancelled.
async fn unfinished_publications(
    cx: &Cx,
    registry: &str,
) -> Result<Vec<pb::RegistryPublication>, PageError> {
    let mut unfinished = Vec::new();
    for state in ["writing_pointers", "preparing"] {
        let page = cx
            .svc
            .list_registry_publications(
                cx.auth(),
                pb::ListRegistryPublicationsRequest {
                    registry: registry.into(),
                    state: state.into(),
                    page_size: 5,
                    page_token: String::new(),
                },
            )
            .await?;
        unfinished.extend(page.publications);
    }
    Ok(unfinished)
}

fn render(cx: &Cx, panel: &Panel<'_>) -> Html {
    let version = assets::asset_version();
    let available = assets::UPLOAD_ENGINE_PRESENT;
    html! {
        link rel="stylesheet" href=(format!("/_assets/upload.css?v={version}"));
        section.panel.upload #upload
            data-upload=(panel.kind)
            data-target=(panel.target)
            data-name=(panel.name)
            data-csrf=(cx.csrf)
            data-engine=(format!("/_assets/{}", assets::upload_engine_js_name()))
            data-module=(format!("/_assets/{}", assets::upload_engine_wasm_name())) {
            div.panel-head {
                div { h2 { (panel.title) } p.panel-about { (panel.about) } }
            }
            @if available {
                noscript {
                    (ui::note(Tone::Warn, "Uploading here needs JavaScript", html! {
                        p { "Turn it on for this site, or use the command below. It does the same." }
                    }))
                }
                div data-upload-app hidden {
                    (panel.app)
                    div.upload-done data-part="summary" tabindex="-1" hidden {
                        h3 data-part="summary-title" {}
                        p data-part="summary-text" {}
                        div data-part="next" { (panel.next) }
                    }
                    (confirmation())
                    p.sr-only data-part="announce" aria-live="polite" {}
                }
                div data-upload-message hidden {}
                script type="module" src=(format!("/_assets/upload.js?v={version}")) {}
            } @else {
                (ui::note(Tone::Warn, "This Hub was built without browser uploads", html! {
                    p { "Use the command below. It does the same." }
                }))
            }
            details.upload-cli data-upload-cli open[!available] {
                summary { "Use the command line instead" }
                p { (panel.command_about) }
                (ui::copyable(&panel.command))
            }
        }
    }
}

/// Notices and overall progress, which both workflows share.
fn activity() -> Html {
    html! {
        div data-part="notice" role="alert" {}
        div.upload-overall data-part="overall" hidden {
            div.upload-overall-line {
                strong data-part="overall-title" {}
                span.dim data-part="overall-detail" {}
            }
            progress data-part="overall-bar" max="1" value="0" aria-label="Overall progress" {}
        }
    }
}

/// The question asked before something is thrown away.
fn confirmation() -> Html {
    html! {
        dialog.upload-dialog data-part="confirm" aria-labelledby="upload-confirm-title" {
            h3 #upload-confirm-title data-part="confirm-title" {}
            p data-part="confirm-text" {}
            div.form-actions {
                button.button.danger type="button" data-do="confirm-yes" {}
                button.button.secondary type="button" data-do="confirm-no" autofocus {}
            }
        }
    }
}

fn cache_app() -> Html {
    html! {
        div.upload-drop data-part="drop" {
            p.upload-drop-title { "Drop files or a folder here" }
            div.form-actions {
                label.button {
                    "Choose files"
                    input.sr-only type="file" multiple accept=".nar,.zst,.xz,.narinfo" data-part="files";
                }
                label.button.secondary {
                    "Choose a folder"
                    input.sr-only type="file" webkitdirectory multiple data-part="folder";
                }
            }
            p.dim data-part="keeps" { "Files are checked before anything is sent." }
        }
        div data-part="rejected" {}
        div.upload-saved data-part="saved" hidden {
            h3 { "Unfinished uploads from this browser" }
            p.dim { "Choose the same file again to continue where it stopped." }
            ul.upload-list data-part="saved-list" {}
        }
        (activity())
        div data-part="hints" {}
        ul.upload-list data-part="list" aria-label="Files to upload" {}
        p.dim data-part="more" hidden {}
        div.form-actions data-part="controls" hidden {
            button.button type="button" data-do="start" { "Upload" }
            button.button.secondary type="button" data-do="pause" hidden { "Pause all" }
            button.button.secondary type="button" data-do="retry" hidden { "Retry failed files" }
            button.button.quiet type="button" data-do="clear" { "Clear the list" }
        }
    }
}

fn registry_app(unfinished: &[pb::RegistryPublication]) -> Html {
    html! {
        @if !unfinished.is_empty() {
            div.upload-saved data-part="saved" {
                h3 { "Unfinished publications" }
                p.dim { "These were started but not published. Visitors don't see them." }
                ul.upload-list {
                    @for publication in unfinished { (unfinished_row(publication)) }
                }
            }
        }
        ol.upload-steps aria-label="Steps" {
            li data-step="choose" aria-current="step" { "Choose the folder" }
            li data-step="review" { "Review" }
            li data-step="upload" { "Upload" }
            li data-step="publish" { "Publish" }
        }
        div data-part="choose" {
            div.upload-drop data-part="drop" {
                p.upload-drop-title { "Drop the prepared folder here" }
                div.form-actions {
                    label.button {
                        "Choose a folder"
                        input.sr-only type="file" webkitdirectory multiple data-part="folder";
                    }
                }
                p.dim { "The folder contains files named HEAD and info/refs. Checking it sends nothing." }
            }
            details {
                summary { "Use a publication description you already have" }
                p.dim { "By default, the Hub's list of files is made from the folder. If a tool wrote a reviewed description (JSON), choose it before the folder, and exactly that list is published." }
                label.field-label for="upload-description" { "Description file" }
                input #upload-description type="file" accept=".json,application/json" data-part="description";
                p.dim data-part="description-status" aria-live="polite" {}
            }
        }
        (activity())
        div data-part="rejected" {}
        div data-part="review" hidden {
            dl.facts data-part="facts" {}
            details {
                summary { "Technical details" }
                dl.facts data-part="technical" {}
            }
        }
        ul.upload-list data-part="list" aria-label="Files that need attention" {}
        p.dim data-part="more" hidden {}
        div.form-actions data-part="controls" hidden {
            button.button type="button" data-do="start" { "Start upload" }
            button.button type="button" data-do="publish" hidden { "Publish" }
            button.button.secondary type="button" data-do="pause" hidden { "Pause" }
            button.button.quiet type="button" data-do="cancel" { "Cancel" }
        }
    }
}

fn unfinished_row(publication: &pb::RegistryPublication) -> Html {
    let publishing = publication.state == "writing_pointers";
    let short = publication.default_commit.get(..12).unwrap_or_default();
    html! {
        li.upload-item {
            div.upload-item-name {
                strong { "Version " code { (short) } }
                span.dim { "Started " (ui::time(publication.created_at)) }
            }
            (ui::badge(
                if publishing { Tone::Warn } else { Tone::Quiet },
                if publishing { "Publishing was interrupted" } else { "Upload not finished" },
            ))
            div.upload-item-actions {
                button.button.secondary type="button" data-do="open"
                    data-id=(publication.publication_id)
                    aria-label=(format!("Continue version {short}")) { "Continue" }
                button.button.quiet type="button" data-do="discard"
                    data-id=(publication.publication_id)
                    data-state=(publication.state)
                    aria-label=(format!("Cancel version {short}")) { "Cancel" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every place the script looks up without checking that it exists.
    const SHARED_PARTS: [&str; 9] = [
        "drop",
        "folder",
        "notice",
        "overall",
        "overall-bar",
        "list",
        "more",
        "controls",
        "rejected",
    ];

    #[test]
    fn both_workflows_offer_what_the_script_expects() {
        for app in [cache_app(), registry_app(&[])] {
            let markup = app.into_string();
            for part in SHARED_PARTS {
                assert!(
                    markup.contains(&format!("data-part=\"{part}\"")),
                    "{part} is missing"
                );
            }
            assert!(!markup.contains("style="), "the policy blocks inline style");
        }
    }

    #[test]
    fn an_interrupted_publication_can_be_continued_or_cancelled() {
        let publication = pb::RegistryPublication {
            publication_id: "publication-1".into(),
            default_commit: "ab".repeat(32),
            state: "writing_pointers".into(),
            ..Default::default()
        };
        let markup = registry_app(&[publication]).into_string();

        assert!(markup.contains("Publishing was interrupted"));
        assert!(markup.contains("data-do=\"open\" data-id=\"publication-1\""));
        assert!(markup.contains("data-do=\"discard\" data-id=\"publication-1\""));
        assert!(!markup.contains(">writing_pointers<"));
    }
}
