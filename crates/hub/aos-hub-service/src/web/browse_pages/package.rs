//! One package: how to install it, what it contains, and what it needs.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use aos_hub_db::db::{IndexStatus, PackageDetail, PlatformDetail, RegistryRecord, VersionDetail};
use aos_hub_model::clock::Instant;
use aos_module_docs::Visibility;
use aos_module_docs::runtime::{
    ModuleReference, NativeOption, OperationReference, RuntimeDocument,
};
use maud::{Html, html};

use super::RegistrySetup;
use super::chrome::{command, crumb, document, hash, query_string, registry_crumbs, state_line};
use super::images::image_download_control;
use super::setup::{narinfo_link, store_path_link};
use crate::web::assets::asset_version;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::reference_ui::{
    AbilityOperationRow, IslandPackageMeta, OptionRow, PageDataKind, ReferenceContext,
    ReferenceFacetBar, ReferencePageData,
};
use crate::web::release_browse::ReleaseContext;
use crate::web::render::human_size;

/// Maximum ability operations rendered inline on a package detail page.
const INLINE_ABILITY_LIMIT: usize = 10;

/// Minimum inline ability operations before rendering a local quick-filter bar.
const INLINE_ABILITY_FILTER_THRESHOLD: usize = 5;

/// Maximum configuration options rendered inline on a package detail page.
const INLINE_OPTION_LIMIT: usize = 20;

/// Maximum compatibility requirement badges shown per kind in the docs summary card.
const DOC_CARD_MAX_COMPAT_BADGES: usize = 4;

/// Maximum store references rendered inline inside `#versions` before linking
/// to `#dependencies`, avoiding triplicating huge store-reference lists.
const ARTIFACT_INLINE_REF_CAP: usize = 12;

/// Maximum store references printed inside `#integrity` raw metadata.
const RAW_METADATA_REF_CAP: usize = 100;

/// One store reference, resolved to the package that publishes it if possible.
///
/// `name` and `version` are `None` when the hash belongs to a store path that
/// no package in this registry publishes, such as a build-time dependency.
#[derive(Debug, Clone)]
pub struct ResolvedDependency {
    /// The referenced store-hash prefix.
    pub hash: String,
    /// The publishing package's name, when the hash resolves.
    pub name: Option<String>,
    /// The publishing package's version, when the hash resolves.
    pub version: Option<String>,
}

/// The dependency neighborhood of one architecture's exact package version.
///
/// Both directions resolve against the selected release catalog and only
/// match artifacts of this architecture.
#[derive(Debug, Clone, Default)]
pub struct PackageClosure {
    /// The architecture and operating system of the artifact.
    pub platform: String,
    /// The latest package version available for this architecture in the release.
    pub version: String,
    /// Forward references of this architecture's artifact, capped by the
    /// handler. [`PackageClosure::dependencies_total`] carries the uncapped count.
    pub dependencies: Vec<ResolvedDependency>,
    /// The total number of forward dependencies before the display cap.
    pub dependencies_total: usize,
    /// Packages that reference this one, as `(name, version)`, capped by the
    /// handler. [`PackageClosure::reverse_total`] carries the uncapped count.
    pub reverse: Vec<(String, String)>,
    /// The total number of reverse dependents before the display cap.
    pub reverse_total: usize,
}

/// Signed indexed documentation reference, without the document itself.
#[derive(Debug, Clone)]
pub struct PackageDocumentationReference {
    /// Exact package identity.
    pub package: String,
    /// Displayed package version.
    pub version: String,
    /// Displayed platform.
    pub platform: String,
    /// Referenced Nix store object.
    pub store_path: String,
    /// Signed canonical document digest.
    pub document_sha256: String,
    /// Signed NAR identity of the referenced object.
    pub nar_hash: String,
    /// All documented `(platform, document_sha256)` siblings for this package
    /// version in the selected release, sorted lexically by platform.
    pub platforms: Vec<(String, String)>,
}

/// Renders a package's page for the selected release.
///
/// `closures` holds one dependency neighborhood per architecture. The two
/// `*_unavailable` flags separate content that failed to load from content that
/// was never published.
#[allow(clippy::too_many_arguments)]
pub fn package_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    detail: &PackageDetail,
    closures: &[PackageClosure],
    setup: &RegistrySetup,
    context: &ReleaseContext,
    documentation: Option<&PackageDocumentationReference>,
    documentation_unavailable: bool,
    ability_reference: Option<&RuntimeDocument>,
    ability_reference_unavailable: bool,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let release = context.selected();
    let latest = detail.versions.first().map(|version| &version.version);
    let page_path = format!("/{slug}/-/packages/{}", urlencode(&detail.name));
    let has_images = artifacts(detail).any(|(_, artifact)| !artifact.images.is_empty());

    let module_ref = ability_reference.and_then(RuntimeDocument::reference);
    let total_operations = module_ref.map_or(0, |reference| {
        count_participating_operations(reference, &detail.name)
    });
    let total_visible_options = module_ref.map_or(0, |reference| {
        count_package_owned_options(reference, &detail.name)
    });

    let show_docs = documentation.is_some() || documentation_unavailable;
    let show_abilities = module_ref.is_some() || ability_reference_unavailable;
    let show_options = module_ref.is_some() || ability_reference_unavailable;

    let mut ref_ctx = ReferenceContext::new(slug).with_release(release);
    if let Some(doc) = documentation {
        ref_ctx = ref_ctx
            .with_coordinate(&doc.package, &doc.version, &doc.platform)
            .with_digest(Some(&doc.document_sha256));
    }

    let scope_platform = documentation
        .map(|doc| doc.platform.as_str())
        .or_else(|| module_ref.map(|reference| reference.system.as_str()));
    let scope_version = documentation
        .map(|doc| doc.version.as_str())
        .or_else(|| latest.map(String::as_str));

    let mut page_data = ReferencePageData::new(PageDataKind::Package, slug);
    page_data.release = release.filter(|value| !value.is_empty()).map(str::to_owned);
    page_data.package = Some(detail.name.clone());
    page_data.version = scope_version.map(str::to_owned);
    page_data.platform = scope_platform.map(str::to_owned);
    page_data.digest = documentation.map(|doc| doc.document_sha256.clone());
    if let Some(reference) = module_ref {
        page_data.package_meta = Some(IslandPackageMeta::from_reference(
            &detail.name,
            scope_version,
            scope_platform,
            reference,
        ));
        let (preview_ops, _, _) = select_inline_operations(reference, &detail.name);
        for (ability, op_name, op_ref) in preview_ops {
            page_data.push_operation(
                None,
                ability,
                op_name,
                op_ref,
                Some(&detail.name),
                scope_version,
                false,
            );
        }
        let (preview_opts, _, _) = select_inline_options(reference, &detail.name);
        for option in preview_opts {
            page_data.push_option(option);
        }
    }
    let composer_src = format!("/_assets/ref-composer.js?v={}", asset_version());

    let body = html! {
        (context.bar(slug, "packages", &page_path, &[]))
        h1 #overview { (detail.name) @if let Some(latest) = latest { " " span.dim { (latest) } } }
        @if !detail.description.is_empty() { p.lede { (detail.description) } }
        (platform_chips(detail))
        nav.package-section-nav aria-label="Package documentation sections" {
            a href="#install" { "Install" }
            @if has_images { a href="#images" { "Disk images" } }
            a href="#versions" { "Versions" }
            a href="#about" { "About" }
            @if show_docs { a href="#configure" { "Documentation" } }
            @if show_abilities {
                a href="#abilities" {
                    "Abilities"
                    @if module_ref.is_some() { " (" (total_operations) ")" }
                }
            }
            @if show_options {
                a href="#options" {
                    "Options"
                    @if module_ref.is_some() { " (" (total_visible_options) ")" }
                }
            }
            a href="#dependencies" { "Dependencies" }
            a href="#integrity" { "Integrity" }
        }
        (install(detail, setup, release))
        (disk_images(registry, detail, setup, release))
        (versions(detail, setup))
        (about(detail, latest.map(String::as_str)))
        @if show_docs {
            (documentation_section(
                slug,
                release,
                documentation,
                module_ref,
                show_options,
                documentation_unavailable,
            ))
        }
        @if show_abilities {
            (abilities_section(
                slug,
                release,
                &detail.name,
                &page_path,
                scope_platform,
                scope_version,
                documentation,
                module_ref,
                ability_reference_unavailable,
                &ref_ctx,
            ))
        }
        @if show_options {
            (options_section(
                slug,
                release,
                &detail.name,
                &page_path,
                scope_platform,
                scope_version,
                documentation,
                module_ref,
                ability_reference_unavailable,
                &ref_ctx,
            ))
        }
        (dependencies(slug, release, closures, setup))
        section #integrity {
            details.raw-metadata {
                summary { "Raw metadata" }
                pre { (raw_metadata(detail)) }
            }
        }
        (page_data.render_island())
        @if module_ref.is_some() {
            script src=(composer_src) defer {}
        }
    };

    let packages_crumb_href = match release.filter(|value| !value.is_empty()) {
        Some(release) => format!("/{slug}/-/packages?release={}", urlencode(release)),
        None => format!("/{slug}/-/packages"),
    };
    document(
        &detail.name,
        &registry_crumbs(
            slug,
            &[
                (packages_crumb_href, "Packages".into()),
                crumb(&detail.name),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

/// Collects the platforms of every version, sorted and without repeats.
fn platforms(detail: &PackageDetail) -> Vec<&str> {
    let mut platforms: Vec<&str> = artifacts(detail)
        .map(|(_, artifact)| artifact.platform.as_str())
        .collect();
    platforms.sort_unstable();
    platforms.dedup();
    platforms
}

/// Iterates every version's platform artifacts, newest version first.
fn artifacts(detail: &PackageDetail) -> impl Iterator<Item = (&VersionDetail, &PlatformDetail)> {
    detail.versions.iter().flat_map(|version| {
        version
            .platforms
            .iter()
            .map(move |artifact| (version, artifact))
    })
}

fn platform_chips(detail: &PackageDetail) -> Html {
    let platforms = platforms(detail);
    html! {
        @if !platforms.is_empty() {
            p.chips { @for platform in platforms { span.chip { (platform) } " " } }
        }
    }
}

/// Renders the install command, then the one-time registry setup it relies on.
fn install(detail: &PackageDetail, setup: &RegistrySetup, release: Option<&str>) -> Html {
    let pinned = setup.pinned(release);
    // A system image replaces the running system instead of joining a profile.
    let subcommand = if detail.sysroot {
        "image install"
    } else {
        "install"
    };
    let Some(add) = pinned.add_command(detail.sysroot) else {
        return html! {
            section #install {
                h2 { "Install" }
                p.dim { "Configure a public delivery route to generate install commands." }
            }
        };
    };
    html! {
        section #install {
            h2 { "Install" }
            (command("install command", &pinned.package_command(subcommand, &detail.name)))
            p.dim {
                @match release {
                    Some(release) => {
                        "Add registry first (pinned to release " strong { (release) } "):"
                    },
                    None => "Add registry first:",
                }
            }
            (command("command to add the registry", &add))
            @if detail.sysroot {
                p.dim { "System package: installing stages a full OS upgrade on this host." }
            }
        }
    }
}

fn about(detail: &PackageDetail, latest: Option<&str>) -> Html {
    let mut rows = Vec::new();
    if let Some(latest) = latest {
        rows.push(("Latest version", html! { (latest) }));
    }
    rows.push((
        "License",
        html! {
            @if detail.license.is_empty() { span.dim { "Not stated" } } @else { (detail.license) }
        },
    ));
    if !detail.maintainer.is_empty() {
        rows.push(("Maintainer", html! { (detail.maintainer) }));
    }
    if let Some(homepage) = &detail.homepage {
        // A published homepage must not become a `javascript:` or `data:` link.
        let is_web = homepage.starts_with("http://") || homepage.starts_with("https://");
        rows.push((
            "Homepage",
            html! {
                @if is_web { a href=(homepage) { (homepage) } } @else { (homepage) }
            },
        ));
    }
    if detail.sysroot {
        rows.push(("Kind", html! { "Complete AOS system" }));
    }
    html! { section #about { h2 { "About" } (ui::facts(&rows)) } }
}

/// Links the bootable disks that system packages publish using the same
/// delivery-aware download resolution as `/{slug}/-/images`.
fn disk_images(
    registry: &RegistryRecord,
    detail: &PackageDetail,
    setup: &RegistrySetup,
    release: Option<&str>,
) -> Html {
    let slug = &registry.slug;
    let images: Vec<_> = artifacts(detail)
        .flat_map(|(version, artifact)| {
            artifact
                .images
                .iter()
                .map(move |image| (version, artifact, image))
        })
        .collect();
    if images.is_empty() {
        return html! {};
    }
    let browse_images_href = match release.filter(|value| !value.is_empty()) {
        Some(rel) => format!("/{slug}/-/images?release={}", urlencode(rel)),
        None => format!("/{slug}/-/images"),
    };
    html! {
        section #images {
            h2 { "Disk images" }
            p { a href=(browse_images_href) { "Browse all images →" } }
            div.table-scroll role="region" aria-label="Disk images" tabindex="0" {
                table {
                    thead { tr {
                        th scope="col" { "Version" }
                        th scope="col" { "Architecture" }
                        th scope="col" { "Format" }
                        th scope="col" { "Size" }
                        th scope="col" { "Disk image" }
                    } }
                    tbody { @for (version, artifact, image) in images {
                        @let image_release = release
                            .filter(|value| !value.is_empty())
                            .unwrap_or(&image.delivery.release);
                        tr {
                            td { (version.version) }
                            td { (image.delivery.architecture) }
                            td { (image.format) }
                            td { (human_size(image.delivery.byte_size)) }
                            td {
                                (image_download_control(
                                    registry,
                                    setup,
                                    setup.download_base(),
                                    setup.hub_url(),
                                    &detail.name,
                                    image_release,
                                    &artifact.platform,
                                    &image.format,
                                    &image.store_path,
                                    &image.delivery,
                                ))
                            }
                        }
                    } }
                }
            }
        }
    }
}

fn versions(detail: &PackageDetail, setup: &RegistrySetup) -> Html {
    html! {
        section #versions {
            h2 { "Versions" }
            @if detail.versions.is_empty() {
                p.dim { "No versions in this release." }
            } @else {
                div.table-scroll role="region" aria-label="Package artifacts" tabindex="0" {
                    table.artifact-table {
                        thead { tr {
                            th scope="col" { "Version" }
                            th scope="col" { "Platform" }
                            th scope="col" { "Download" }
                            th scope="col" { "Installed" }
                        } }
                        @for (version, artifact) in artifacts(detail) { (artifact_rows(version, artifact, setup)) }
                    }
                }
            }
        }
    }
}

fn artifact_rows(
    version: &VersionDetail,
    artifact: &PlatformDetail,
    setup: &RegistrySetup,
) -> Html {
    html! {
        tbody.artifact {
            tr.artifact-summary {
                td {
                    (version.version)
                    @if let Some(previous) = &version.previous { div.subline { "upgrades " (previous) } }
                }
                td { (artifact.platform) }
                td { (human_size(artifact.nar_size)) }
                td { (human_size(artifact.closure_size)) }
            }
            tr.artifact-detail {
                th scope="row" { "store path" }
                td colspan="3" { (store_path_link(setup, &artifact.store_path)) }
            }
            @if !artifact.source_drv.is_empty() {
                tr.artifact-detail {
                    th scope="row" { "source drv" }
                    td colspan="3" { (store_path_link(setup, &artifact.source_drv)) }
                }
            }
            tr.artifact-detail {
                th scope="row" { "NAR hash" }
                td colspan="3" { (hash(&artifact.nar_hash)) }
            }
            @if !artifact.refs.is_empty() {
                tr.artifact-detail {
                    th scope="row" { "references" }
                    td.artifact-references colspan="3" {
                        @let shown = artifact.refs.len().min(ARTIFACT_INLINE_REF_CAP);
                        @for reference in &artifact.refs[..shown] { (narinfo_link(setup, reference)) " " }
                        @if artifact.refs.len() > shown {
                            a.dim href="#dependencies" {
                                "… +" (artifact.refs.len() - shown) " more (see Dependencies)"
                            }
                        }
                    }
                }
            }
        }
    }
}

fn package_docs_path(slug: &str, package: &str, version: &str, platform: &str) -> String {
    format!(
        "/{slug}/-/docs/{}/{}/{}",
        urlencode(package),
        urlencode(version),
        urlencode(platform),
    )
}

#[allow(clippy::too_many_arguments)]
fn package_docs_href(
    slug: &str,
    package: &str,
    version: &str,
    platform: &str,
    release: Option<&str>,
    digest: &str,
    section: Option<&str>,
    scope: Option<&str>,
    anchor: Option<&str>,
) -> String {
    let path = package_docs_path(slug, package, version, platform);
    let query = query_string(&[
        ("release", release.filter(|value| !value.is_empty())),
        ("digest", Some(digest)),
        ("section", section),
        ("scope", scope),
    ]);
    let mut href = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };
    if let Some(fragment) = anchor.filter(|value| !value.is_empty()) {
        href.push('#');
        href.push_str(fragment);
    }
    href
}

fn count_participating_operations(reference: &ModuleReference, package: &str) -> usize {
    reference
        .abilities
        .values()
        .flat_map(BTreeMap::values)
        .filter(|op_ref| op_ref.participation_for(package).participates())
        .count()
}

fn count_package_owned_options(reference: &ModuleReference, package: &str) -> usize {
    reference
        .options
        .iter()
        .filter(|option| option.visibility != Visibility::Hidden && option.owner == package)
        .count()
}

fn visibility_rank(visibility: Visibility) -> u8 {
    match visibility {
        Visibility::Public => 0,
        Visibility::Internal => 1,
        Visibility::Hidden => 2,
    }
}

fn documentation_section(
    slug: &str,
    release: Option<&str>,
    documentation: Option<&PackageDocumentationReference>,
    module_ref: Option<&ModuleReference>,
    has_inline_options: bool,
    unavailable: bool,
) -> Html {
    html! {
        section.package-docs.ref-doc-section #configure {
            h2 { "Documentation" }
            @if let Some(doc) = documentation {
                @let full_ref_href = package_docs_href(
                    slug,
                    &doc.package,
                    &doc.version,
                    &doc.platform,
                    release,
                    &doc.document_sha256,
                    None,
                    None,
                    None,
                );
                @let options_ref_href = package_docs_href(
                    slug,
                    &doc.package,
                    &doc.version,
                    &doc.platform,
                    release,
                    &doc.document_sha256,
                    Some("options"),
                    None,
                    Some("options"),
                );
                @let browse_options_href = if has_inline_options {
                    "#options"
                } else {
                    options_ref_href.as_str()
                };
                @let abilities_query = query_string(&[
                    ("release", release.filter(|value| !value.is_empty())),
                    ("platform", Some(doc.platform.as_str())),
                    ("q", Some(doc.package.as_str())),
                ]);
                @let abilities_href = format!("/{slug}/-/abilities?{abilities_query}");
                @let fallback_platform = [(doc.platform.clone(), doc.document_sha256.clone())];
                @let platforms: &[(String, String)] = if doc.platforms.is_empty() {
                    &fallback_platform
                } else {
                    &doc.platforms
                };

                div.ref-doc-card {
                    div.ref-doc-card-head {
                        (ui::badge(Tone::Good, "Verified reference"))
                        span.ref-doc-card-digest { (hash(&doc.document_sha256)) }
                    }

                    nav.ref-platform-pills aria-label="Documented platforms" {
                        span.ref-meta-label { "Platforms" }
                        @for (platform, digest) in platforms {
                            @let plat_href = package_docs_href(
                                slug,
                                &doc.package,
                                &doc.version,
                                platform,
                                release,
                                digest,
                                None,
                                None,
                                None,
                            );
                            a.ref-platform-pill
                                href=(plat_href)
                                aria-current=[(platform == &doc.platform).then_some("true")] {
                                (platform)
                            }
                        }
                    }

                    @if let Some(reference) = module_ref {
                        @let public_count = reference
                            .options
                            .iter()
                            .filter(|option| {
                                option.owner == doc.package && option.visibility == Visibility::Public
                            })
                            .count();
                        @let op_count = count_participating_operations(reference, &doc.package);
                        @let req_count = reference.module_requirements.len();
                        @let has_compat = reference.os_release.is_some()
                            || !reference.os_requirements.is_empty()
                            || !reference.module_requirements.is_empty();

                        p.ref-doc-card-counts {
                            strong { (public_count) }
                            @if public_count == 1 { " public option" } @else { " public options" }
                            " · "
                            strong { (op_count) }
                            @if op_count == 1 { " operation" } @else { " operations" }
                            " · "
                            strong { (req_count) }
                            @if req_count == 1 {
                                " module requirement"
                            } @else {
                                " module requirements"
                            }
                        }

                        @if has_compat {
                            div.ref-doc-card-compat {
                                @if let Some(os) = &reference.os_release {
                                    span.ref-badge { "OS " (os.name) " " (os.version) }
                                }
                                @for req in reference.os_requirements.iter().take(DOC_CARD_MAX_COMPAT_BADGES) {
                                    span.ref-badge { "Requires OS " (req.os_version) }
                                }
                                @let extra_os = reference
                                    .os_requirements
                                    .len()
                                    .saturating_sub(DOC_CARD_MAX_COMPAT_BADGES);
                                @if extra_os > 0 {
                                    span.ref-badge { "+" (extra_os) " more OS reqs" }
                                }
                                @for req in reference.module_requirements.iter().take(DOC_CARD_MAX_COMPAT_BADGES) {
                                    span.ref-badge { (req.package) " " (req.package_version) }
                                }
                                @let extra_mod = reference
                                    .module_requirements
                                    .len()
                                    .saturating_sub(DOC_CARD_MAX_COMPAT_BADGES);
                                @if extra_mod > 0 {
                                    span.ref-badge { "+" (extra_mod) " more module reqs" }
                                }
                            }
                        }
                    }

                    div.ref-doc-card-actions {
                        (ui::button("Open full interactive reference →", &full_ref_href))
                        (ui::button_secondary("Browse options →", browse_options_href))
                        (ui::button_secondary("View in Abilities →", &abilities_href))
                    }
                }
            } @else if unavailable {
                (ui::note(Tone::Warn, "Documentation temporarily unavailable", html! {
                    p { "Reload to retry." }
                }))
            }
        }
    }
}

fn select_inline_operations<'a>(
    reference: &'a ModuleReference,
    package_name: &str,
) -> (
    Vec<(&'a str, &'a str, &'a OperationReference)>,
    usize,
    usize,
) {
    let mut participating: Vec<(&str, &str, &OperationReference)> = Vec::new();
    let mut transitive_count = 0usize;
    for (ability, ops) in &reference.abilities {
        for (op_name, op_ref) in ops {
            if op_ref.participation_for(package_name).participates() {
                participating.push((ability.as_str(), op_name.as_str(), op_ref));
            } else {
                transitive_count += 1;
            }
        }
    }
    participating.sort_by_key(|(ability, op_name, _)| (*ability, *op_name));
    let own_total = participating.len();
    participating.truncate(INLINE_ABILITY_LIMIT);
    (participating, own_total, transitive_count)
}

fn select_inline_options<'a>(
    reference: &'a ModuleReference,
    package_name: &str,
) -> (Vec<&'a NativeOption>, usize, usize) {
    let mut package_owned: Vec<&NativeOption> = Vec::new();
    let mut inherited_count = 0usize;
    for option in &reference.options {
        if option.visibility == Visibility::Hidden {
            continue;
        }
        if option.owner == package_name {
            package_owned.push(option);
        } else {
            inherited_count += 1;
        }
    }

    package_owned
        .sort_by_key(|option| (visibility_rank(option.visibility), option.path.as_slice()));

    let total_own = package_owned.len();
    package_owned.truncate(INLINE_OPTION_LIMIT);
    (package_owned, total_own, inherited_count)
}

#[allow(clippy::too_many_arguments)]
fn abilities_section(
    slug: &str,
    release: Option<&str>,
    package_name: &str,
    page_path: &str,
    scope_platform: Option<&str>,
    scope_version: Option<&str>,
    documentation: Option<&PackageDocumentationReference>,
    module_ref: Option<&ModuleReference>,
    unavailable: bool,
    ref_ctx: &ReferenceContext<'_>,
) -> Html {
    let (inline_ops, own_ops, transitive_ops) = module_ref
        .map(|reference| select_inline_operations(reference, package_name))
        .unwrap_or_default();
    let inline_ops = inline_ops.as_slice();

    let abilities_ref_href = documentation.map(|doc| {
        package_docs_href(
            slug,
            &doc.package,
            &doc.version,
            &doc.platform,
            release,
            &doc.document_sha256,
            Some("abilities"),
            None,
            Some("abilities"),
        )
    });
    let transitive_abilities_href = documentation.map(|doc| {
        package_docs_href(
            slug,
            &doc.package,
            &doc.version,
            &doc.platform,
            release,
            &doc.document_sha256,
            Some("abilities"),
            Some("deps"),
            Some("abilities"),
        )
    });

    let filter_action = documentation.map_or_else(
        || page_path.to_owned(),
        |doc| package_docs_path(slug, &doc.package, &doc.version, &doc.platform),
    );
    let mut filter_hidden: Vec<(&str, &str)> = Vec::new();
    if let Some(rel) = release.filter(|value| !value.is_empty()) {
        filter_hidden.push(("release", rel));
    }
    if let Some(doc) = documentation {
        filter_hidden.push(("digest", doc.document_sha256.as_str()));
        filter_hidden.push(("section", "abilities"));
    }

    html! {
        section #abilities .ref-doc-section
            data-ref-scope
            data-ref-noun="operations"
            data-ref-total=[module_ref.map(|_| own_ops)]
            data-ref-slug=(slug)
            data-ref-release=[release.filter(|value| !value.is_empty())]
            data-ref-platform=[scope_platform]
            data-ref-package=(package_name)
            data-ref-version=[scope_version] {
            div.ref-section-head {
                h2 {
                    "Abilities"
                    @if module_ref.is_some() {
                        " "
                        span.ref-count { "(" (own_ops) ")" }
                    }
                }
                @if transitive_ops > 0 {
                    @let pill_text = format!(
                        "+{transitive_ops} transitive dependency {} in full reference",
                        if transitive_ops == 1 { "ability" } else { "abilities" },
                    );
                    @if let Some(href) = transitive_abilities_href.as_deref() {
                        a.ref-inherited-pill href=(href) { (pill_text) }
                    } @else {
                        span.ref-inherited-pill { (pill_text) }
                    }
                }
            }
            @if module_ref.is_some() {
                @if own_ops == 0 {
                    @if transitive_ops > 0 {
                        (ui::empty(
                            &format!("{package_name} does not directly declare, handle, or consume any ability operations."),
                            transitive_abilities_href.as_deref().map(|href| html! {
                                div.ref-empty-action {
                                    (ui::button_secondary(
                                        &format!("Include transitive dependency abilities (+{transitive_ops})"),
                                        href,
                                    ))
                                }
                            }),
                        ))
                    } @else {
                        (ui::empty("Declares no runtime ability operations.", None))
                    }
                } @else {
                    @if inline_ops.len() > INLINE_ABILITY_FILTER_THRESHOLD {
                        @let summary = if own_ops > inline_ops.len() {
                            format!(
                                "Showing {} of {own_ops} operations (preview).",
                                inline_ops.len(),
                            )
                        } else {
                            format!(
                                "Showing {} of {} operations.",
                                inline_ops.len(),
                                inline_ops.len(),
                            )
                        };
                        (ReferenceFacetBar {
                            action: &filter_action,
                            aria_label: "Filter ability operations",
                            query_name: "q",
                            query_value: "",
                            query_placeholder: "Filter operations by ability, name, owner, or field…",
                            submit_label: "Filter",
                            hidden: &filter_hidden,
                            facets: &[],
                            active_chips: &[],
                            result_summary: Some(summary),
                            clear_href: None,
                            local_filter: true,
                            show_toggle_all: true,
                        }.render())
                    }
                    @for (ability, op_name, op_ref) in inline_ops {
                        (AbilityOperationRow::new(ability, op_name, op_ref, ref_ctx)
                            .focus_owner(Some(package_name))
                            .render())
                    }
                    @if own_ops > INLINE_ABILITY_LIMIT {
                        div.ref-inline-footer {
                            @let cta_text = format!(
                                "Showing {} of {own_ops} operations — View all in Package Reference →",
                                inline_ops.len(),
                            );
                            @if let Some(href) = abilities_ref_href.as_deref() {
                                a.ref-inline-cta href=(href) { (cta_text) }
                            } @else {
                                span.dim { (cta_text) }
                            }
                        }
                    }
                }
            } @else if unavailable {
                (ui::note(Tone::Warn, "Abilities temporarily unavailable", html! {
                    p { "Reload to retry." }
                }))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn options_section(
    slug: &str,
    release: Option<&str>,
    package_name: &str,
    page_path: &str,
    scope_platform: Option<&str>,
    scope_version: Option<&str>,
    documentation: Option<&PackageDocumentationReference>,
    module_ref: Option<&ModuleReference>,
    unavailable: bool,
    ref_ctx: &ReferenceContext<'_>,
) -> Html {
    let (inline_options, total_own, inherited_count) = module_ref
        .map(|reference| select_inline_options(reference, package_name))
        .unwrap_or_default();
    let inline_options = inline_options.as_slice();

    let options_ref_href = documentation.map(|doc| {
        package_docs_href(
            slug,
            &doc.package,
            &doc.version,
            &doc.platform,
            release,
            &doc.document_sha256,
            Some("options"),
            None,
            Some("options"),
        )
    });
    let all_options_ref_href = documentation.map(|doc| {
        package_docs_href(
            slug,
            &doc.package,
            &doc.version,
            &doc.platform,
            release,
            &doc.document_sha256,
            Some("options"),
            Some("all"),
            Some("options"),
        )
    });

    let filter_action = documentation.map_or_else(
        || page_path.to_owned(),
        |doc| package_docs_path(slug, &doc.package, &doc.version, &doc.platform),
    );
    let mut filter_hidden: Vec<(&str, &str)> = Vec::new();
    if let Some(rel) = release.filter(|value| !value.is_empty()) {
        filter_hidden.push(("release", rel));
    }
    if let Some(doc) = documentation {
        filter_hidden.push(("digest", doc.document_sha256.as_str()));
        filter_hidden.push(("section", "options"));
    }

    html! {
        section #options .ref-doc-section
            data-ref-scope
            data-ref-noun="options"
            data-ref-total=[module_ref.map(|_| total_own)]
            data-ref-slug=(slug)
            data-ref-release=[release.filter(|value| !value.is_empty())]
            data-ref-platform=[scope_platform]
            data-ref-package=(package_name)
            data-ref-version=[scope_version] {
            div.ref-section-head {
                h2 {
                    "Options"
                    @if module_ref.is_some() {
                        " "
                        span.ref-count { "(" (total_own) ")" }
                    }
                }
                @if inherited_count > 0 {
                    @let pill_text = format!(
                        "+{inherited_count} inherited / @base {} in full reference",
                        if inherited_count == 1 { "option" } else { "options" },
                    );
                    @if let Some(href) = all_options_ref_href.as_deref() {
                        a.ref-inherited-pill href=(href) { (pill_text) }
                    } @else {
                        span.ref-inherited-pill { (pill_text) }
                    }
                }
            }
            @if module_ref.is_some() {
                @if total_own == 0 {
                    @if inherited_count > 0 {
                        (ui::empty(
                            &format!("{package_name} declares no package-owned configuration options."),
                            all_options_ref_href.as_deref().map(|href| html! {
                                div.ref-empty-action {
                                    (ui::button_secondary(
                                        &format!("View inherited & @base options ({inherited_count})"),
                                        href,
                                    ))
                                }
                            }),
                        ))
                    } @else {
                        (ui::empty("Declares no configurable options.", None))
                    }
                } @else {
                    @let summary = if total_own > inline_options.len() {
                        format!(
                            "Showing {} of {total_own} options (preview).",
                            inline_options.len(),
                        )
                    } else {
                        format!(
                            "Showing {} of {} options.",
                            inline_options.len(),
                            inline_options.len(),
                        )
                    };
                    (ReferenceFacetBar {
                        action: &filter_action,
                        aria_label: "Filter configuration options",
                        query_name: "q",
                        query_value: "",
                        query_placeholder: "Filter option path, type, owner, or description…",
                        submit_label: "Filter",
                        hidden: &filter_hidden,
                        facets: &[],
                        active_chips: &[],
                        result_summary: Some(summary),
                        clear_href: None,
                        local_filter: true,
                        show_toggle_all: true,
                    }.render())
                    @for option in inline_options {
                        (OptionRow::new(option, ref_ctx).render())
                    }
                    @if total_own > inline_options.len() {
                        div.ref-inline-footer {
                            @let cta_text = format!(
                                "Showing {} of {total_own} options — Browse all options & configuration tree in Reference →",
                                inline_options.len(),
                            );
                            @if let Some(href) = options_ref_href.as_deref() {
                                a.ref-inline-cta href=(href) { (cta_text) }
                            } @else {
                                span.dim { (cta_text) }
                            }
                        }
                    } @else if let Some(href) = options_ref_href.as_deref() {
                        div.ref-inline-footer {
                            a.ref-inline-cta href=(href) {
                                "Browse all options & configuration tree in Reference →"
                            }
                        }
                    }
                }
            } @else if unavailable {
                (ui::note(Tone::Warn, "Options temporarily unavailable", html! {
                    p { "Reload to retry." }
                }))
            }
        }
    }
}

fn dependencies(
    slug: &str,
    release: Option<&str>,
    closures: &[PackageClosure],
    setup: &RegistrySetup,
) -> Html {
    let package_href = |name: &str| {
        let query = release
            .filter(|release| !release.is_empty())
            .map(|release| format!("?release={}", urlencode(release)))
            .unwrap_or_default();
        format!("/{slug}/-/packages/{}{query}", urlencode(name))
    };
    html! {
        h2 #dependencies { "Dependencies" }
        div.package-dependencies {
            @if closures.is_empty() {
                p.dim { "No architecture artifacts recorded in this release." }
            }
            @for closure in closures {
                section.package-dependency-platform {
                    h3 { (closure.platform) }
                    p.dim { "Version " code { (closure.version) } " in this release." }

                    @let dep_total = closure.dependencies_total.max(closure.dependencies.len());
                    h4 { "Dependencies (" (dep_total) ")" }
                    @if closure.dependencies.is_empty() {
                        p.dim { "No runtime dependencies recorded." }
                    } @else {
                        ul.deps { @for dependency in &closure.dependencies {
                            li { @match &dependency.name {
                                Some(name) => {
                                    a href=(package_href(name)) { (name) }
                                    @if let Some(version) = &dependency.version { " " span.dim { (version) } }
                                },
                                None => (narinfo_link(setup, &dependency.hash)),
                            } }
                        } }
                        @if dep_total > closure.dependencies.len() {
                            p.dim { "… and " (dep_total - closure.dependencies.len()) " more" }
                        }
                    }

                    h4 { "Required by (" (closure.reverse_total) ")" }
                    @if closure.reverse.is_empty() {
                        p.dim { "No packages in this registry require it." }
                    } @else {
                        ul.deps { @for (name, version) in &closure.reverse {
                            li { a href=(package_href(name)) { (name) } " " span.dim { (version) } }
                        } }
                        @if closure.reverse_total > closure.reverse.len() {
                            p.dim { "… and " (closure.reverse_total - closure.reverse.len()) " more" }
                        }
                    }
                }
            }
        }
    }
}

/// Writes the complete index record as text; the template escapes it.
fn raw_metadata(detail: &PackageDetail) -> String {
    let mut text = String::new();
    // Writing to a `String` cannot fail.
    let _ = writeln!(text, "name         {}", detail.name);
    let _ = writeln!(text, "description  {}", detail.description);
    let _ = writeln!(text, "license      {}", detail.license);
    let _ = writeln!(text, "maintainer   {}", detail.maintainer);
    if let Some(homepage) = &detail.homepage {
        let _ = writeln!(text, "homepage     {homepage}");
    }
    let _ = writeln!(text, "sysroot      {}", detail.sysroot);

    for version in &detail.versions {
        let _ = writeln!(text, "\n[[versions]]\nversion      {}", version.version);
        if let Some(previous) = &version.previous {
            let _ = writeln!(text, "previous     {previous}");
        }
        for artifact in &version.platforms {
            let _ = writeln!(text, "  [{}]", artifact.platform);
            let _ = writeln!(text, "  store_path    {}", artifact.store_path);
            let _ = writeln!(text, "  nar_hash      {}", artifact.nar_hash);
            let _ = writeln!(text, "  nar_size      {}", artifact.nar_size);
            let _ = writeln!(text, "  closure_size  {}", artifact.closure_size);
            if !artifact.source_drv.is_empty() {
                let _ = writeln!(text, "  source_drv    {}", artifact.source_drv);
            }
            if !artifact.refs.is_empty() {
                let shown = artifact.refs.len().min(RAW_METADATA_REF_CAP);
                if artifact.refs.len() > shown {
                    let _ = writeln!(
                        text,
                        "  references    {} … (+{} more)",
                        artifact.refs[..shown].join(" "),
                        artifact.refs.len() - shown
                    );
                } else {
                    let _ = writeln!(text, "  references    {}", artifact.refs.join(" "));
                }
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry, release_context, setup};
    use super::*;

    fn documentation_reference() -> PackageDocumentationReference {
        let x86_digest = format!("sha256:{}", "3".repeat(64));
        let arm_digest = format!("sha256:{}", "5".repeat(64));
        PackageDocumentationReference {
            package: "nginx".into(),
            version: "1.30.4".into(),
            platform: "x86_64-linux".into(),
            store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nginx-docs.json".into(),
            document_sha256: x86_digest.clone(),
            nar_hash: format!("sha256:{}", "4".repeat(64)),
            platforms: vec![
                ("aarch64-linux".into(), arm_digest),
                ("x86_64-linux".into(), x86_digest),
            ],
        }
    }

    fn assert_strict_csp(html: &str) {
        assert!(
            !html.contains(" style="),
            "package page must not emit inline style= attributes"
        );
        for chunk in html.split("<script").skip(1) {
            let tag_end = chunk.find('>').unwrap_or(chunk.len());
            let attrs = &chunk[..tag_end];
            assert!(
                attrs.contains("src=\"/_assets/") || attrs.contains("type=\"application/json\""),
                "unexpected inline <script{attrs}>"
            );
        }
    }

    /// A platform artifact fixture with the given refs.
    fn platform(name: &str, store_path: &str, refs: &[&str]) -> PlatformDetail {
        PlatformDetail {
            platform: name.into(),
            store_path: store_path.into(),
            nar_hash: "sha256:aa".into(),
            nar_size: 1024,
            closure_size: 4096,
            source_drv: format!("/var/lib/store/{name}drv-x.drv"),
            refs: refs.iter().map(|r| (*r).to_string()).collect(),
            images: Vec::new(),
        }
    }

    #[test]
    fn system_image_package_page_uses_system_registry_and_image_install() {
        let detail = PackageDetail {
            name: "aos-system".into(),
            description: "Operating system image".into(),
            homepage: None,
            license: "MIT".into(),
            maintainer: "aos".into(),
            sysroot: true,
            versions: Vec::new(),
        };
        let registry = registry();
        let setup = setup(&registry, "https://download.example/demo", &[]);

        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("2026.08"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );

        assert!(html.contains("apm registry --system add https://download.example/demo/"));
        assert!(html.contains("apm image install aos-system --registry demo-2026.08"));
        assert!(html.contains("System package: installing stages a full OS upgrade on this host."));
        assert!(!html.contains("apm install aos-system"));
        assert!(!html.contains("href=\"#overview\""));
        assert!(!html.contains("href=\"#configure\""));
        assert!(!html.contains("href=\"#abilities\""));
        assert!(html.find("id=\"install\"").unwrap() < html.find("id=\"versions\"").unwrap());
        assert!(html.find("id=\"versions\"").unwrap() < html.find("id=\"about\"").unwrap());
    }

    #[tokio::test]
    async fn package_homepage_requires_http_scheme() {
        let mut detail = PackageDetail {
            name: "curl".into(),
            description: "URL transfers".into(),
            homepage: Some("javascript:alert(1)".into()),
            license: "MIT".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: Vec::new(),
        };
        let closure = PackageClosure::default();
        let registry = registry();
        let setup = setup(&registry, "http://hub.example/demo", &[]);
        let html = package_page(
            &registry,
            None,
            &detail,
            std::slice::from_ref(&closure),
            &setup,
            &release_context("1.0.0"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(
            !html.contains("href=\"javascript:"),
            "javascript: homepage must not become a link: {html}"
        );
        assert!(html.contains("javascript:alert(1)"), "still shown as text");

        detail.homepage = Some("https://curl.se".into());
        let html = package_page(
            &registry,
            None,
            &detail,
            std::slice::from_ref(&closure),
            &setup,
            &release_context("1.0.0"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("<a href=\"https://curl.se\">"));
    }

    #[tokio::test]
    async fn package_page_is_data_rich() {
        let detail = PackageDetail {
            name: "curl".into(),
            description: "URL transfers".into(),
            homepage: Some("https://curl.se".into()),
            license: "MIT".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: vec![VersionDetail {
                version: "8.5.0".into(),
                previous: None,
                platforms: vec![platform(
                    "x86_64-linux",
                    "/var/lib/store/aaaa-curl-8.5.0",
                    &["bbbb", "cccc"],
                )],
            }],
        };
        let closure = PackageClosure {
            platform: "x86_64-linux".into(),
            version: "8.5.0".into(),
            dependencies: vec![
                ResolvedDependency {
                    hash: "bbbb".into(),
                    name: Some("zlib".into()),
                    version: Some("1.3.1".into()),
                },
                ResolvedDependency {
                    hash: "cccc".into(),
                    name: None,
                    version: None,
                },
            ],
            dependencies_total: 2,
            reverse: vec![("git".into(), "2.43.0".into())],
            reverse_total: 1,
        };
        let registry = registry();
        let caches = [("https://cache.example/demo".into(), 40)];
        let setup = setup(&registry, "http://hub.example/demo", &caches);
        let html = package_page(
            &registry,
            None,
            &detail,
            std::slice::from_ref(&closure),
            &setup,
            &release_context("1.0.0"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        // Header carries the latest version and a prominent description.
        assert!(html.contains("<h1 id=\"overview\">curl <span class=\"dim\">8.5.0</span>"));
        assert!(html.contains("class=\"lede\">URL transfers"));
        // Platform chips near the top.
        assert!(html.contains("class=\"chip\">x86_64-linux"));
        // Install snippet: apm is the consumer CLI.
        assert!(html.contains("apm install curl"));
        assert!(html.contains("apm registry add http://hub.example/demo/ --name demo"));
        assert!(html.contains("apm install curl --registry demo-1.0.0"));
        assert!(html.contains("--trust-key demo:Ed25519:AAAA"));
        // A resolved dependency links to its package page; an unresolved one
        // falls back to its narinfo permalink.
        assert!(html.contains("Dependencies (2)"));
        assert!(html.contains("<h3>x86_64-linux</h3>"));
        assert!(html.contains("Version <code>8.5.0</code> in this release."));
        assert_eq!(
            html.matches("class=\"package-dependency-platform\"")
                .count(),
            1
        );
        assert!(html.contains("<a href=\"/demo/-/packages/zlib?release=1.0.0\">zlib</a>"));
        assert!(html.contains("href=\"http://hub.example/demo/cccc.narinfo\""));
        // Reverse dependency.
        assert!(html.contains("Required by (1)"));
        assert!(html.contains("<a href=\"/demo/-/packages/git?release=1.0.0\">git</a>"));
        // Bounded summary columns sit above full-width download rows for the
        // output and source derivation.
        assert!(html.contains("class=\"artifact-summary\""));
        assert!(html.contains("<th scope=\"row\">store path</th>"));
        assert!(html.contains("<th scope=\"row\">source drv</th>"));
        assert!(html.contains("<th scope=\"row\">NAR hash</th>"));
        assert!(html.contains("href=\"http://hub.example/demo/aaaa.narinfo\""));
        assert!(html.contains("colspan=\"3\""));
        // Raw-metadata disclosure block.
        assert!(html.contains("<details class=\"raw-metadata\">"));
        assert!(html.contains("<summary>Raw metadata</summary>"));
    }

    #[test]
    fn package_page_uses_the_registry_setup_identity_and_cache_stack() {
        let mut registry = registry();
        registry.slug = "andyl/main".into();
        registry.trust_keys = vec![
            "andyl-main:Ed25519:AAAA".into(),
            "andyl-main:Ed25519:BBBB".into(),
        ];
        let caches = [
            ("https://cache.example/secondary/".into(), 50),
            ("https://cache.example/primary/".into(), 100),
        ];
        let setup = setup(&registry, "https://cdn.example/andyl/main/", &caches);
        let detail = PackageDetail {
            name: "minisign".into(),
            description: "sign files".into(),
            homepage: None,
            license: "ISC".into(),
            maintainer: "Andyl, Inc.".into(),
            sysroot: false,
            versions: Vec::new(),
        };

        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );

        assert!(html.contains(
            "apm registry add https://cdn.example/andyl/main/ --name andyl-main-1.0.0 \
             --trust-key andyl-main:Ed25519:AAAA"
        ));
        assert!(html.contains("--trust-key andyl-main:Ed25519:BBBB"));
        assert!(html.contains("apm install minisign"));
        assert!(html.contains("apm install minisign --registry andyl-main-1.0.0"));
        assert!(!html.contains("substituters = https://cache.example"));
        assert!(!html.contains("apm registry add https://hub.example"));
    }

    #[tokio::test]
    async fn package_page_escapes_html_in_name_and_description() {
        let detail = PackageDetail {
            name: "<script>x</script>".into(),
            description: "<img src=x onerror=1>".into(),
            homepage: None,
            license: "MIT".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: Vec::new(),
        };
        let registry = registry();
        let setup = setup(&registry, "http://hub.example/demo", &[]);
        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(!html.contains("<script>x</script>"));
        assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(!html.contains("<img src=x onerror=1>"));
        assert!(html.contains("&lt;img src=x onerror=1&gt;"));
    }

    #[test]
    fn package_documentation_links_preserve_release_and_exact_digest() {
        let registry = registry();
        let reference = documentation_reference();
        let detail = PackageDetail {
            name: "nginx".into(),
            description: "HTTP server".into(),
            homepage: None,
            license: "BSD-2-Clause".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: Vec::new(),
        };
        let setup = setup(&registry, "https://hub.example/demo", &[]);
        let package_html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            Some(&reference),
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(package_html.contains("<h2>Documentation</h2>"));
        assert!(package_html.contains("class=\"ref-doc-card\""));
        assert!(package_html.contains("Verified reference"));
        assert!(package_html.contains("release=1.0.0&amp;digest=sha256%3A"));
        assert!(!package_html.contains("Verified from"));
        assert!(package_html.contains("aria-label=\"Package documentation sections\""));
        assert!(package_html.contains("href=\"#integrity\""));
        assert!(!package_html.contains("HTTP &lt;proxy&gt; service"));
        assert!(package_html.contains("Open full interactive reference →"));
        assert!(package_html.contains("Browse options →"));
        assert!(package_html.contains("View in Abilities →"));
        assert!(
            package_html
                .contains("/demo/-/abilities?release=1.0.0&amp;platform=x86_64-linux&amp;q=nginx")
        );
        assert!(
            package_html
                .contains("/-/docs/nginx/1.30.4/aarch64-linux?release=1.0.0&amp;digest=sha256%3A")
        );
        assert!(
            package_html
                .contains("/-/docs/nginx/1.30.4/x86_64-linux?release=1.0.0&amp;digest=sha256%3A")
        );
        assert!(
            package_html.find("id=\"versions\"").unwrap()
                < package_html.find("id=\"configure\"").unwrap()
        );
        assert!(!package_html.contains("HTTP <proxy> service"));
        assert!(!package_html.contains("/-/api/v1/documentation/sha256:"));
        assert_strict_csp(&package_html);
    }

    #[test]
    fn unified_package_reference_renders_summary_card_abilities_and_options_without_raw_dump() {
        let registry = registry();
        let reference = documentation_reference();
        let doc_json = serde_json::to_vec(&serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", "nginx"],
            "system": "x86_64-linux",
            "packages": [
                {"name": "nginx", "version": "1.30.4"},
                {"name": "systemd-backend", "version": "256.0.0"}
            ],
            "osRelease": {"name": "AOS", "version": "2026.9.0"},
            "osRequirements": [{"owner": "nginx", "osVersion": ">=2026.8.0"}],
            "moduleRequirements": [
                {"owner": "nginx", "package": "systemd-backend", "packageVersion": ">=256.0.0"}
            ],
            "options": [
                {
                    "path": ["aos", "services", "nginx", "internal_flag"],
                    "owner": "nginx",
                    "description": "Internal nginx knob.",
                    "type": {"kind": "bool"},
                    "visibility": "internal",
                    "readOnly": false,
                    "extensible": false,
                    "hasDefault": true
                },
                {
                    "path": ["aos", "services", "nginx", "port"],
                    "owner": "nginx",
                    "description": "Listening HTTP port for nginx.",
                    "type": {"kind": "integer", "min": 1, "max": 65535},
                    "visibility": "public",
                    "readOnly": false,
                    "extensible": false,
                    "hasDefault": true
                },
                {
                    "path": ["aos", "services", "nginx", "secret_key"],
                    "owner": "nginx",
                    "description": "Hidden secret option.",
                    "type": {"kind": "string"},
                    "visibility": "hidden",
                    "readOnly": true,
                    "extensible": false,
                    "hasDefault": false
                },
                {
                    "path": ["aos", "base", "hostname"],
                    "owner": "@base",
                    "description": "Host system name.",
                    "type": {"kind": "string"},
                    "visibility": "public",
                    "readOnly": false,
                    "extensible": false,
                    "hasDefault": true
                }
            ],
            "abilities": {
                "service": {
                    "ensure": {
                        "input": {
                            "unit": {
                                "description": "Unit name.",
                                "type": {"kind": "string"}
                            }
                        },
                        "result": {
                            "active": {
                                "description": "Active state.",
                                "type": {"kind": "bool"}
                            }
                        },
                        "inputType": {"kind": "record", "fields": {"unit": {"kind": "string"}}, "optional_fields": []},
                        "resultType": {"kind": "record", "fields": {"active": {"kind": "bool"}}, "optional_fields": []},
                        "handlerAvailable": true,
                        "configuredEffects": ["nginx.service"],
                        "sources": {
                            "input": [{"file": "/base.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "result": [{"file": "/base.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "handler": [{"file": "/systemd.nix", "owner": "systemd-backend", "priority": 100, "provenance": "package"}],
                            "effects": [{"file": "/nginx.nix", "owner": "nginx", "priority": 100, "provenance": "package"}]
                        }
                    }
                }
            }
        }))
        .unwrap();
        let runtime_doc = RuntimeDocument::from_json(&doc_json).unwrap();
        let detail = PackageDetail {
            name: "nginx".into(),
            description: "HTTP server".into(),
            homepage: None,
            license: "BSD-2-Clause".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: vec![VersionDetail {
                version: "1.30.4".into(),
                previous: None,
                platforms: vec![platform(
                    "x86_64-linux",
                    "/nix/store/aaaa-nginx-1.30.4",
                    &[],
                )],
            }],
        };
        let setup = setup(&registry, "https://hub.example/demo", &[]);
        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            Some(&reference),
            false,
            Some(&runtime_doc),
            false,
            Instant::now(),
            &anon(),
        );

        // Zero raw RuntimeDocument::render_html() leftovers outside the bounded JSON data island.
        assert!(!html.contains("Imported configuration document; not live runtime state."));
        assert!(!html.contains("<h2>Runtime abilities</h2>"));
        assert!(!html.contains("<summary>Full text reference</summary>"));
        let island_start = html
            .find("<script id=\"ref-page-data\" type=\"application/json\">")
            .expect("package page must emit #ref-page-data island");
        assert!(!html[..island_start].contains("{\"kind\":\"integer\""));

        // Nav exposes Documentation, Abilities (N), Options (M) scoped to package-owned/participating.
        assert!(html.contains("href=\"#configure\">Documentation</a>"));
        assert!(html.contains("href=\"#abilities\">Abilities (1)</a>"));
        assert!(html.contains("href=\"#options\">Options (2)</a>"));

        // Documentation summary card with sibling platform pills, package-owned counts, compat, and CTAs.
        assert!(html.contains("class=\"ref-doc-card\""));
        assert!(html.contains("Verified reference"));
        assert!(html.contains("aarch64-linux"));
        assert!(html.contains("x86_64-linux"));
        assert!(html.contains("<strong>1</strong> public option"));
        assert!(html.contains("<strong>1</strong> operation"));
        assert!(html.contains("<strong>1</strong> module requirement"));
        assert!(html.contains("OS AOS 2026.9.0"));
        assert!(html.contains("Requires OS &gt;=2026.8.0"));
        assert!(html.contains("systemd-backend &gt;=256.0.0"));
        assert!(html.contains("href=\"#options\""));
        assert!(
            html.contains("/demo/-/abilities?release=1.0.0&amp;platform=x86_64-linux&amp;q=nginx")
        );

        // Shared AbilityOperationRow focused on nginx: shows `consumes` + provenance chips (not `declares`/`handles`).
        assert_eq!(html.matches("data-ref-kind=\"operation\"").count(), 1);
        assert!(html.contains(">consumes<"));
        assert!(!html.contains(">declares<"));
        assert!(!html.contains(">handles<"));
        assert!(html.contains("declared by "));
        assert!(html.contains("handled by "));
        assert!(html.contains("href=\"/demo/-/packages/systemd-backend?release=1.0.0\""));
        assert!(html.contains("href=\"/demo/-/packages/nginx?release=1.0.0\""));
        assert!(!html.contains("/packages/@base"));
        assert!(html.contains("class=\"ref-owner ref-owner-env\""));

        // Dedicated #options section: hidden skipped, package-owned public first, inherited pill links to scope=all.
        assert_eq!(html.matches("data-ref-kind=\"option\"").count(), 2);
        assert!(!html.contains("secret_key"));
        assert!(
            html.find("data-ref-path=\"aos.services.nginx.port\"")
                .unwrap()
                < html
                    .find("data-ref-path=\"aos.services.nginx.internal_flag\"")
                    .unwrap()
        );
        assert!(html.contains("int [1..65535]"));
        assert!(html.contains("+1 inherited / @base option in full reference"));
        assert!(html.contains("scope=all#options"));
        assert!(html.contains("Showing 2 of 2 options."));
        assert!(html.contains("Browse all options &amp; configuration tree in Reference →"));

        // Forward-compatible data-ref-* scope attributes match package-owned totals.
        assert!(html.contains("data-ref-total=\"1\""));
        assert!(html.contains("data-ref-total=\"2\""));
        assert!(html.contains("data-ref-slug=\"demo\""));
        assert!(html.contains("data-ref-release=\"1.0.0\""));
        assert!(html.contains("data-ref-platform=\"x86_64-linux\""));
        assert!(html.contains("data-ref-package=\"nginx\""));
        assert!(html.contains("data-ref-version=\"1.30.4\""));

        assert_strict_csp(&html);
    }

    #[test]
    fn zero_operation_package_renders_quiet_empty_state_without_base_boilerplate() {
        let registry = registry();
        let reference = documentation_reference();
        let doc_json = serde_json::to_vec(&serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", "nginx"],
            "system": "x86_64-linux",
            "packages": [{"name": "nginx", "version": "1.30.4"}],
            "options": [],
            "abilities": {}
        }))
        .unwrap();
        let runtime_doc = RuntimeDocument::from_json(&doc_json).unwrap();
        let detail = PackageDetail {
            name: "nginx".into(),
            description: "HTTP server".into(),
            homepage: None,
            license: "BSD-2-Clause".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: Vec::new(),
        };
        let setup = setup(&registry, "https://hub.example/demo", &[]);
        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            Some(&reference),
            false,
            Some(&runtime_doc),
            false,
            Instant::now(),
            &anon(),
        );

        assert!(html.contains("Declares no runtime ability operations."));
        assert!(html.contains("Declares no configurable options."));
        assert!(!html.contains("@base"));
        assert!(!html.contains("Imported configuration document; not live runtime state."));
        assert!(!html.contains("Full text reference"));
        assert_strict_csp(&html);
    }

    #[test]
    fn large_synthetic_package_bounds_inline_rows_and_stays_under_150_kib() {
        let registry = registry();
        let reference = documentation_reference();

        let mut options = Vec::with_capacity(250);
        for index in 0..180 {
            options.push(serde_json::json!({
                "path": ["aos", "services", "nginx", format!("opt_{index:03}")],
                "owner": "nginx",
                "description": format!("Package-owned public option {index}."),
                "type": {"kind": "integer", "min": 0, "max": 1000},
                "visibility": "public",
                "readOnly": false,
                "extensible": false,
                "hasDefault": true
            }));
        }
        for index in 0..20 {
            options.push(serde_json::json!({
                "path": ["aos", "services", "nginx", format!("internal_{index:02}")],
                "owner": "nginx",
                "description": format!("Package-owned internal option {index}."),
                "type": {"kind": "bool"},
                "visibility": "internal",
                "readOnly": true,
                "extensible": false,
                "hasDefault": false
            }));
        }
        for index in 0..20 {
            options.push(serde_json::json!({
                "path": ["aos", "helper", format!("dep_{index:02}")],
                "owner": "helper-pkg",
                "description": format!("Dependency option {index}."),
                "type": {"kind": "string"},
                "visibility": "public",
                "readOnly": false,
                "extensible": false,
                "hasDefault": true
            }));
        }
        for index in 0..30 {
            options.push(serde_json::json!({
                "path": ["aos", "base", format!("base_{index:02}")],
                "owner": "@base",
                "description": format!("Base OS option {index}."),
                "type": {"kind": "string"},
                "visibility": "public",
                "readOnly": false,
                "extensible": false,
                "hasDefault": true
            }));
        }

        let mut service_ops = serde_json::Map::new();
        for index in 0..30 {
            service_ops.insert(
                format!("op_{index:02}"),
                serde_json::json!({
                    "input": {
                        "target": {"description": "Target name.", "type": {"kind": "string"}}
                    },
                    "result": {
                        "ok": {"description": "Outcome.", "type": {"kind": "bool"}}
                    },
                    "inputType": {"kind": "record", "fields": {"target": {"kind": "string"}}, "optional_fields": []},
                    "resultType": {"kind": "record", "fields": {"ok": {"kind": "bool"}}, "optional_fields": []},
                    "handlerAvailable": true,
                    "configuredEffects": ["default"],
                    "sources": {
                        "input": [{"file": "/base.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                        "result": [{"file": "/base.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                        "handler": [{"file": "/systemd.nix", "owner": "systemd-backend", "priority": 100, "provenance": "package"}],
                        "effects": [{"file": "/nginx.nix", "owner": "nginx", "priority": 100, "provenance": "package"}]
                    }
                }),
            );
        }

        let doc_json = serde_json::to_vec(&serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", "nginx"],
            "system": "x86_64-linux",
            "packages": [{"name": "nginx", "version": "1.30.4"}],
            "options": options,
            "abilities": {"service": service_ops}
        }))
        .unwrap();
        let runtime_doc = RuntimeDocument::from_json(&doc_json).unwrap();
        let detail = PackageDetail {
            name: "nginx".into(),
            description: "Large synthetic system package".into(),
            homepage: None,
            license: "BSD-2-Clause".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: vec![VersionDetail {
                version: "1.30.4".into(),
                previous: None,
                platforms: vec![platform(
                    "x86_64-linux",
                    "/nix/store/aaaa-nginx-1.30.4",
                    &[],
                )],
            }],
        };
        let setup = setup(&registry, "https://hub.example/demo", &[]);
        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            Some(&reference),
            false,
            Some(&runtime_doc),
            false,
            Instant::now(),
            &anon(),
        );

        assert!(
            html.len() < 150 * 1024,
            "package page HTML must stay under 150 KiB; got {} bytes",
            html.len()
        );
        assert!(html.contains("Abilities (30)"));
        assert!(html.contains("Options (200)"));

        // Abilities capped at 10 inline, with instant client-side filter (> 5), preview count, and CTA.
        assert_eq!(html.matches("data-ref-kind=\"operation\"").count(), 10);
        assert!(html.contains("data-ref-total=\"30\""));
        assert!(html.contains("Showing 10 of 30 operations (preview)."));
        assert!(html.contains("Showing 10 of 30 operations — View all in Package Reference →"));
        assert!(html.contains("section=abilities#abilities"));

        // Options capped at 20 inline (package-owned public first), inherited pill, preview count, and CTA.
        assert_eq!(html.matches("data-ref-kind=\"option\"").count(), 20);
        assert!(html.contains("data-ref-total=\"200\""));
        assert!(html.contains("Showing 20 of 200 options (preview)."));
        assert!(html.contains("data-ref-path=\"aos.services.nginx.opt_000\""));
        assert!(html.contains("data-ref-path=\"aos.services.nginx.opt_019\""));
        assert!(!html.contains("data-ref-path=\"aos.services.nginx.opt_020\""));
        assert!(!html.contains("data-ref-path=\"aos.services.nginx.internal_00\""));
        assert!(html.contains("+50 inherited / @base options in full reference"));
        assert!(html.contains(
            "Showing 20 of 200 options — Browse all options &amp; configuration tree in Reference →"
        ));
        assert!(html.contains("section=options#options"));

        // Both inline filter bars present.
        assert_eq!(html.matches("data-ref-local-filter").count(), 2);

        // Bounded #ref-page-data JSON island matches the exact inline preview slice.
        let island_prefix = "<script id=\"ref-page-data\" type=\"application/json\">";
        let start = html
            .find(island_prefix)
            .expect("package page must emit #ref-page-data island")
            + island_prefix.len();
        let end = start + html[start..].find("</script>").expect("closing island tag");
        let island: serde_json::Value =
            serde_json::from_str(&html[start..end]).expect("valid island JSON");
        assert_eq!(island["pageKind"], "package");
        assert_eq!(island["options"].as_array().map(Vec::len), Some(20));
        assert_eq!(island["operations"].as_array().map(Vec::len), Some(10));
        assert!(html.contains("/_assets/ref-composer.js?v="));

        // Zero raw dump leftovers & strict CSP.
        assert!(!html.contains("Imported configuration document; not live runtime state."));
        assert!(!html.contains("<h2>Runtime abilities</h2>"));
        assert!(!html.contains("<summary>Full text reference</summary>"));
        assert_strict_csp(&html);
    }

    #[test]
    fn pure_library_package_hides_base_options_and_transitive_abilities_with_opt_in_links() {
        let registry = registry();
        let mut reference = documentation_reference();
        reference.package = "abseil-cpp".into();
        let doc_json = serde_json::to_vec(&serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", "abseil-cpp"],
            "system": "x86_64-linux",
            "packages": [{"name": "abseil-cpp", "version": "20240722.0"}],
            "options": [
                {
                    "path": ["aos", "abilities"],
                    "owner": "@base",
                    "description": "Base abilities.",
                    "type": {"kind": "string"},
                    "visibility": "public",
                    "readOnly": false,
                    "extensible": false,
                    "hasDefault": false
                },
                {
                    "path": ["assertions"],
                    "owner": "@base",
                    "description": "Assertions.",
                    "type": {"kind": "string"},
                    "visibility": "public",
                    "readOnly": false,
                    "extensible": false,
                    "hasDefault": false
                }
            ],
            "abilities": {
                "device": {
                    "present": {
                        "input": {},
                        "result": {},
                        "inputType": {"kind": "record", "fields": {}, "optional_fields": []},
                        "resultType": {"kind": "record", "fields": {}, "optional_fields": []},
                        "handlerAvailable": true,
                        "configuredEffects": [],
                        "sources": {
                            "input": [{"file": "/dev.nix", "owner": "device-provider", "priority": 100, "provenance": "package"}],
                            "result": [{"file": "/dev.nix", "owner": "device-provider", "priority": 100, "provenance": "package"}],
                            "handler": [{"file": "/dev.nix", "owner": "device-provider", "priority": 100, "provenance": "package"}],
                            "effects": []
                        }
                    }
                }
            }
        }))
        .unwrap();
        let runtime_doc = RuntimeDocument::from_json(&doc_json).unwrap();
        let detail = PackageDetail {
            name: "abseil-cpp".into(),
            description: "C++ library".into(),
            homepage: None,
            license: "Apache-2.0".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: Vec::new(),
        };
        let setup = setup(&registry, "https://hub.example/demo", &[]);
        let html = package_page(
            &registry,
            None,
            &detail,
            &[],
            &setup,
            &release_context("1.0.0"),
            Some(&reference),
            false,
            Some(&runtime_doc),
            false,
            Instant::now(),
            &anon(),
        );

        assert!(html.contains("Abilities (0)"));
        assert!(html.contains("Options (0)"));
        assert_eq!(html.matches("data-ref-kind=\"option\"").count(), 0);
        assert_eq!(html.matches("data-ref-kind=\"operation\"").count(), 0);
        assert!(html.contains("abseil-cpp declares no package-owned configuration options."));
        assert!(html.contains("View inherited &amp; @base options (2)"));
        assert!(html.contains("scope=all#options"));
        assert!(html.contains(
            "abseil-cpp does not directly declare, handle, or consume any ability operations."
        ));
        assert!(html.contains("Include transitive dependency abilities (+1)"));
        assert!(html.contains("scope=deps#abilities"));
        assert_strict_csp(&html);
    }

    #[test]
    fn disk_images_reuse_delivery_aware_downloads_and_preserve_release_links() {
        use aos_hub_db::db::ImageDetail;
        use aos_registry_format::manifest::{
            ImageArtifactContractDocumentReference, ImageArtifactContractReference,
            ImageCompression, ImageDelivery, ImageTarget,
        };

        let make_delivery = |object_key: &str| ImageDelivery {
            schema_version: 3,
            release: "2026.9.0".into(),
            platform: "x86_64-linux".into(),
            architecture: "x86_64".into(),
            logical_image_id: "d".repeat(64),
            logical_disk_sha256: "a".repeat(64),
            filename: "aos-2026.9.0.qcow2".into(),
            object_key: object_key.into(),
            media_type: "application/vnd.aos.disk-image.qcow2".into(),
            compression: ImageCompression::None,
            byte_size: 4096,
            sha256: "b".repeat(64),
            compatible_targets: vec![ImageTarget::QemuKvm],
            artifact_contract: ImageArtifactContractReference {
                schema: "aos.image.metadata/v2".into(),
                document: ImageArtifactContractDocumentReference {
                    filename: "metadata".into(),
                    object_key: "releases/edge/2026.9.0/images/server/x86_64-linux/metadata".into(),
                    store_path: String::new(),
                    nar_hash: String::new(),
                    nar_size: 0,
                    media_type: "application/json".into(),
                    byte_size: 128,
                    sha256: "c".repeat(64),
                },
                artifacts: None,
            },
        };

        let direct_obj = "releases/edge/2026.9.0/images/server/x86_64-linux/qcow2";
        let make_detail = |store_path: &str| PackageDetail {
            name: "aos-system".into(),
            description: "System".into(),
            homepage: None,
            license: "MIT".into(),
            maintainer: "aos".into(),
            sysroot: true,
            versions: vec![VersionDetail {
                version: "2026.9.0".into(),
                previous: None,
                platforms: vec![PlatformDetail {
                    platform: "x86_64-linux".into(),
                    store_path: "/nix/store/aaaa-aos-system".into(),
                    nar_hash: "sha256:aa".into(),
                    nar_size: 1024,
                    closure_size: 4096,
                    source_drv: String::new(),
                    refs: Vec::new(),
                    images: vec![ImageDetail {
                        format: "qcow2".into(),
                        store_path: store_path.into(),
                        nar_hash: String::new(),
                        nar_size: 0,
                        delivery: make_delivery(direct_obj),
                    }],
                }],
            }],
        };

        let reg = registry();
        let ctx = release_context("2026.9.0");

        // 1. Public split-origin CDN direct image uses download_base + preserves ?release=.
        let cdn_setup =
            setup(&reg, "https://cdn.example/demo", &[]).with_hub_url("https://hub.example");
        let cdn_html = package_page(
            &reg,
            None,
            &make_detail(""),
            &[],
            &cdn_setup,
            &ctx,
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(cdn_html.contains("href=\"/demo/-/images?release=2026.9.0\""));
        assert!(cdn_html.contains("href=\"/demo/-/packages?release=2026.9.0\""));
        assert!(cdn_html.contains(&format!("href=\"https://cdn.example/demo/{direct_obj}\"")));
        assert!(!cdn_html.contains(&format!("href=\"/demo/{direct_obj}\"")));

        // 2. Private registry direct image routes through /-/images/{id}/{key}.
        let mut private_reg = reg.clone();
        private_reg.visibility = "private".into();
        let priv_html = package_page(
            &private_reg,
            None,
            &make_detail(""),
            &[],
            &cdn_setup,
            &ctx,
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(priv_html.contains(&format!(
            "href=\"/-/images/{}/{direct_obj}\"",
            private_reg.id
        )));

        // 3. Store-backed image emits verified CLI commands instead of a dead href.
        let store_html = package_page(
            &reg,
            None,
            &make_detail("/nix/store/00000000000000000000000000000000-image"),
            &[],
            &cdn_setup,
            &ctx,
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(store_html.contains("aos image download --hub=https://hub.example"));
        assert!(!store_html.contains(&format!("href=\"/demo/{direct_obj}\"")));
    }

    #[test]
    fn store_references_are_bounded_across_versions_dependencies_and_integrity() {
        let refs: Vec<String> = (0..180).map(|i| format!("hash{i:04}")).collect();
        let detail = PackageDetail {
            name: "meta".into(),
            description: "Meta package".into(),
            homepage: None,
            license: "MIT".into(),
            maintainer: "aos".into(),
            sysroot: false,
            versions: vec![VersionDetail {
                version: "1.0.0".into(),
                previous: None,
                platforms: vec![PlatformDetail {
                    platform: "x86_64-linux".into(),
                    store_path: "/nix/store/aaaa-meta".into(),
                    nar_hash: "sha256:aa".into(),
                    nar_size: 1024,
                    closure_size: 4096,
                    source_drv: String::new(),
                    refs,
                    images: Vec::new(),
                }],
            }],
        };
        let closure = PackageClosure {
            platform: "x86_64-linux".into(),
            version: "1.0.0".into(),
            dependencies: (0..100)
                .map(|i| ResolvedDependency {
                    hash: format!("hash{i:04}"),
                    name: Some(format!("dep-{i:03}")),
                    version: Some("1.0.0".into()),
                })
                .collect(),
            dependencies_total: 180,
            reverse: Vec::new(),
            reverse_total: 0,
        };
        let reg = registry();
        let s = setup(&reg, "https://cdn.example/demo", &[]);
        let html = package_page(
            &reg,
            None,
            &detail,
            std::slice::from_ref(&closure),
            &s,
            &release_context("1.0.0"),
            None,
            false,
            None,
            false,
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("… +168 more (see Dependencies)"));
        assert!(html.contains("Dependencies (180)"));
        assert!(html.contains("… and 80 more"));
        assert!(html.contains("… (+80 more)"));
        assert!(!html.contains("hash0179"));
    }
}
