//! The abilities page: what a release's packages offer to and need from a system.

use anyhow::Result;
use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use aos_module_docs::runtime::RuntimeDocument;
use aos_module_docs::runtime::deployment::NativeReleaseGraph;
use maud::{Html, html};

use super::browse_pages::{crumb, document, hash, query_string, registry_crumbs, state_line};
use super::console::manage::ui;
use super::console_render::{SessionIndicator, urlencode};
use super::release_browse::ReleaseContext;

/// Renders every declaration in a release's reference graph for one platform.
///
/// # Errors
///
/// Returns an error if a retained reference fails its checked identity.
#[allow(clippy::too_many_arguments)]
pub fn page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    graph: &NativeReleaseGraph,
    platforms: &[String],
    digest: &str,
    started: Instant,
    session: &SessionIndicator,
) -> Result<String> {
    let slug = &registry.slug;
    let references = graph
        .references
        .iter()
        .map(|reference| {
            let identity = &reference.identity;
            let href = format!(
                "/{slug}/-/docs/{}/{}/{}?{}",
                urlencode(&identity.package),
                urlencode(&identity.version),
                urlencode(&identity.platform),
                query_string(&[
                    ("release", Some(&graph.release)),
                    ("digest", Some(&identity.document_sha256.to_string())),
                ])
            );
            Ok((identity, href, reference.check()?))
        })
        .collect::<Result<Vec<_>>>()?;
    // The graph covers one platform, so its first reference names it.
    let shown_platform = references
        .first()
        .map(|(identity, _, _)| identity.platform.as_str());

    let content = html! {
        @if platforms.len() > 1 {
            nav.target-picker aria-label="Platform" {
                span { "Platform" }
                @for platform in platforms {
                    a href=(format!("/{slug}/-/abilities?{}", query_string(&[
                        ("release", Some(&graph.release)),
                        ("platform", Some(platform)),
                    ]))) aria-current=[(shown_platform == Some(platform)).then_some("true")] { (platform) }
                }
            }
        }
        @if references.len() > 1 {
            nav.ability-index aria-label="Packages on this page" {
                h2 { "Packages" }
                ul.deps { @for (index, (identity, _, _)) in references.iter().enumerate() {
                    li { a href=(format!("#reference-{index}")) { (identity.package) } " " span.dim { (identity.version) } }
                } }
            }
        }
        @for (index, (identity, href, reference)) in references.iter().enumerate() {
            section id=(format!("reference-{index}")) {
                h2 { (identity.package) " " span.dim { (identity.version) } }
                p { a href=(href) { "Exact package reference" } }
                (rendered(reference))
            }
        }
        details {
            summary { "Where this comes from" }
            (ui::facts(&[
                ("Commit", hash(&graph.registry_commit)),
                ("Reference graph digest", hash(digest)),
            ]))
        }
    };
    Ok(frame(registry, status, context, content, started, session))
}

/// Renders the page when there are no declarations to show.
///
/// `release` is the selected release, or `None` when the registry has none.
#[must_use]
pub fn empty_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    release: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let title = match release {
        Some(_) => "No native ability declarations have been published in this release.",
        None => "No native ability declarations have been published in this registry yet.",
    };
    let content = ui::empty(
        title,
        "Packages that run services or change system settings publish them. Another release may include some.",
        None,
    );
    frame(registry, status, context, content, started, session)
}

/// Embeds a reference, whose renderer escapes published text itself.
fn rendered(reference: &RuntimeDocument) -> Html {
    Html::from_already_escaped(reference.render_html())
}

/// Wraps `content` in the heading, explanation, and release selector.
fn frame(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    content: Html,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let body = html! {
        (context.nav(slug, "abilities"))
        h1 { "Native ability declarations" }
        p.lede {
            "An ability is an operation one package offers and others rely on, such as creating a user or starting a service."
        }
        p.dim {
            "These are the signed declarations in the release. They say what packages are designed to do, not what is running on any machine."
        }
        (context.selector(slug, &format!("/{slug}/-/abilities"), &[]))
        (content)
    };
    document(
        "Native ability declarations",
        &registry_crumbs(slug, &[crumb("Abilities")]),
        body,
        &state_line(status, started),
        session,
    )
}
