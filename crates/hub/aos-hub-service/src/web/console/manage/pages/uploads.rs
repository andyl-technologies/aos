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

/// Configuration for one upload panel.
struct Panel<'a> {
    /// `cache` or `registry`, which selects the script's workflow.
    kind: &'static str,
    /// Identifier the engine sends to the Hub.
    target: &'a str,
    /// Name shown to people.
    name: &'a str,
    title: &'static str,
    command: String,
    app: Html,
    /// Shown after upload completes.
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

    // A cache without a public URL can still be filled from here, so a missing
    // one only changes the example command.
    let url = cx
        .svc
        .cache_public_address(&cache.stable_id)
        .await?
        .unwrap_or_else(|| "<cache-url>".into());
    let reload = cx.here_with(&[]);

    let panel = render(
        cx,
        &Panel {
            kind: "cache",
            target: &cache.stable_id,
            name: &cache.name,
            title: "Upload objects",
            command: format!("aos cache push --to {url} <store-path>"),
            app: cache_app(),
            next: html! {
                p { "Index refreshes every 15 minutes; Nix can fetch immediately once .nar and .narinfo upload." }
                div.form-actions {
                    a.button href=(reload) { "Refresh list" }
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
            title: "Upload release",
            command: format!(
                "aos hub registry publish upload {} --root <dir> --hub {}",
                registry.slug,
                cx.deps.external_url.trim_end_matches('/')
            ),
            app: registry_app(&unfinished),
            next: html! {
                p { "Indexing new publication." }
                div.form-actions {
                    a.button href=(cx.route.base_path) { "View registry" }
                    a.button.secondary href=(cx.here_with(&[])) { "Refresh history" }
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
                h2 { (panel.title) }
            }
            @if available {
                noscript {
                    (ui::note(Tone::Warn, "JavaScript required", html! {
                        p { "Enable JavaScript for browser uploads, or use the CLI command below." }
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
                (ui::note(Tone::Warn, "Browser uploads disabled", html! {
                    p { "Use the CLI command below." }
                }))
            }
            details.upload-cli data-upload-cli open {
                summary { "CLI command" }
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

/// Confirmation dialog for discarding in-progress state.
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
            p.upload-drop-title { "Drop files or folder" }
            div.form-actions {
                label.button {
                    "Choose files"
                    input.sr-only type="file" multiple accept=".nar,.zst,.xz,.narinfo" data-part="files";
                }
                label.button.secondary {
                    "Choose folder"
                    input.sr-only type="file" webkitdirectory multiple data-part="folder";
                }
            }
            p.dim data-part="keeps" { "Matching .nar (.nar, .nar.zst, .nar.xz) and .narinfo files." }
        }
        div data-part="rejected" {}
        div.upload-saved data-part="saved" hidden {
            h3 { "Resumable uploads" }
            p.dim { "Re-select the same file to resume." }
            ul.upload-list data-part="saved-list" {}
        }
        (activity())
        div data-part="hints" {}
        ul.upload-list data-part="list" aria-label="Files to upload" {}
        p.dim data-part="more" hidden {}
        div.form-actions data-part="controls" hidden {
            button.button type="button" data-do="start" { "Upload" }
            button.button.secondary type="button" data-do="pause" hidden { "Pause" }
            button.button.secondary type="button" data-do="retry" hidden { "Retry failed" }
            button.button.quiet type="button" data-do="clear" { "Clear" }
        }
    }
}

fn registry_app(unfinished: &[pb::RegistryPublication]) -> Html {
    html! {
        @if !unfinished.is_empty() {
            div.upload-saved data-part="saved" {
                h3 { "Unfinished publications" }
                ul.upload-list {
                    @for publication in unfinished { (unfinished_row(publication)) }
                }
            }
        }
        ol.upload-steps aria-label="Steps" {
            li data-step="choose" aria-current="step" { "Select" }
            li data-step="review" { "Review" }
            li data-step="upload" { "Upload" }
            li data-step="publish" { "Publish" }
        }
        div data-part="choose" {
            div.upload-drop data-part="drop" {
                p.upload-drop-title { "Drop prepared directory" }
                div.form-actions {
                    label.button {
                        "Choose folder"
                        input.sr-only type="file" webkitdirectory multiple data-part="folder";
                    }
                }
                p.dim { "Directory prepared by apr (contains HEAD and info/refs)." }
            }
            details {
                summary { "Use manifest JSON" }
                label.field-label for="upload-description" { "Manifest file" }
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
        ul.upload-list data-part="list" aria-label="Files needing attention" {}
        p.dim data-part="more" hidden {}
        div.form-actions data-part="controls" hidden {
            button.button type="button" data-do="start" { "Upload" }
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
                strong { "Commit " code { (short) } }
                span.dim { "Started " (ui::time(publication.created_at)) }
            }
            (ui::badge(
                if publishing { Tone::Warn } else { Tone::Quiet },
                if publishing { "Interrupted" } else { "Incomplete" },
            ))
            div.upload-item-actions {
                button.button.secondary type="button" data-do="open"
                    data-id=(publication.publication_id)
                    aria-label=(format!("Resume {short}")) { "Resume" }
                button.button.quiet type="button" data-do="discard"
                    data-id=(publication.publication_id)
                    data-state=(publication.state)
                    aria-label=(format!("Cancel {short}")) { "Cancel" }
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

        assert!(markup.contains("Interrupted"));
        assert!(markup.contains("data-do=\"open\" data-id=\"publication-1\""));
        assert!(markup.contains("data-do=\"discard\" data-id=\"publication-1\""));
        assert!(!markup.contains(">writing_pointers<"));
    }
}
