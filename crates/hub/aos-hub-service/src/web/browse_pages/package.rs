//! One package: how to install it, what it contains, and what it needs.

use std::fmt::Write as _;

use aos_hub_db::db::{IndexStatus, PackageDetail, PlatformDetail, RegistryRecord, VersionDetail};
use aos_hub_model::clock::Instant;
use aos_module_docs::runtime::RuntimeDocument;
use maud::{Html, html};

use super::RegistrySetup;
use super::chrome::{command, crumb, document, hash, query_string, registry_crumbs, state_line};
use super::setup::{narinfo_link, store_path_link};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::release_browse::ReleaseContext;
use crate::web::render::human_size;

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
    /// Forward references of this architecture's artifact.
    pub dependencies: Vec<ResolvedDependency>,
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

    let body = html! {
        (context.nav(slug, "packages"))
        h1 #overview { (detail.name) @if let Some(latest) = latest { " " span.dim { (latest) } } }
        @if !detail.description.is_empty() { p.lede { (detail.description) } }
        (platform_chips(detail))
        (context.selector(slug, &page_path, &[]))
        (install(detail, setup, release))
        nav.package-section-nav aria-label="Package documentation sections" {
            a href="#overview" { "Overview" }
            a href="#install" { "Install" }
            a href="#about" { "About" }
            a href="#versions" { "Versions" }
            a href="#configure" { "Documentation" }
            a href="#abilities" { "Abilities" }
            a href="#dependencies" { "Dependencies" }
            a href="#integrity" { "Integrity" }
        }
        (about(detail, latest.map(String::as_str)))
        (disk_images(slug, detail))
        (versions(detail, setup))
        (documentation_link(slug, release, documentation, documentation_unavailable))
        (abilities(ability_reference, ability_reference_unavailable))
        (dependencies(slug, release, closures, setup))
        section #integrity {
            details.raw-metadata {
                summary { "Raw metadata" }
                pre { (raw_metadata(detail)) }
            }
        }
    };

    document(
        &detail.name,
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/packages"), "Packages".into()),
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
                p.dim { "Install commands appear here once the registry has a public address to download from." }
            }
        };
    };
    html! {
        section #install {
            h2 { "Install" }
            (command("install command", &pinned.package_command(subcommand, &detail.name)))
            p {
                @match release {
                    Some(release) => {
                        "First time? Add the registry before installing. This entry is pinned to release "
                        strong { (release) } ", so it keeps giving you the same version:"
                    },
                    None => "First time? Add the registry before installing:",
                }
            }
            (command("command to add the registry", &add))
            @if detail.sysroot {
                p.dim { "This package is a complete operating system. Installing it prepares an upgrade of the machine you run it on." }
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

/// Links the bootable disks that system packages publish.
fn disk_images(slug: &str, detail: &PackageDetail) -> Html {
    let images: Vec<_> = artifacts(detail)
        .flat_map(|(version, artifact)| artifact.images.iter().map(move |image| (version, image)))
        .collect();
    if images.is_empty() {
        return html! {};
    }
    html! {
        section {
            h2 { "Disk images" }
            p.dim {
                "Bootable disks built from this package. "
                a href=(format!("/{slug}/-/images")) { "The images page" }
                " helps you pick one and shows how to verify it."
            }
            div.table-scroll role="region" aria-label="Disk images" tabindex="0" {
                table {
                    thead { tr {
                        th scope="col" { "Version" }
                        th scope="col" { "Architecture" }
                        th scope="col" { "Format" }
                        th scope="col" { "Size" }
                        th scope="col" { "Disk image" }
                    } }
                    tbody { @for (version, image) in images {
                        tr {
                            td { (version.version) }
                            td { (image.delivery.architecture) }
                            td { (image.format) }
                            td { (human_size(image.delivery.byte_size)) }
                            td {
                                a href=(format!("/{slug}/{}", image.delivery.object_key))
                                    download=(image.delivery.filename) { "Download" }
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
                p.dim { "This release lists no versions of this package." }
            } @else {
                p.dim {
                    "Download is the package itself. Installed is the package together with everything it needs."
                }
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
                        @for reference in &artifact.refs { (narinfo_link(setup, reference)) " " }
                    }
                }
            }
        }
    }
}

fn documentation_link(
    slug: &str,
    release: Option<&str>,
    documentation: Option<&PackageDocumentationReference>,
    unavailable: bool,
) -> Html {
    html! {
        section.package-docs #configure {
            h2 { "Documentation" }
            @if let Some(documentation) = documentation {
                @let path = format!(
                    "/{slug}/-/docs/{}/{}/{}",
                    urlencode(&documentation.package),
                    urlencode(&documentation.version),
                    urlencode(&documentation.platform),
                );
                @let query = query_string(&[
                    ("digest", Some(documentation.document_sha256.as_str())),
                    ("release", release),
                ]);
                p { "Every option this package accepts, with its type, default, and meaning." }
                p { a href=(format!("{path}?{query}")) { "View package documentation →" } }
            } @else if unavailable {
                (ui::note(Tone::Warn, "Documentation is temporarily unavailable for this release.", html! {
                    p { "The rest of this page is complete. Reload to try again." }
                }))
            } @else {
                p.dim { "No documentation was published for this package in this release." }
            }
        }
    }
}

fn abilities(reference: Option<&RuntimeDocument>, unavailable: bool) -> Html {
    html! {
        section #abilities {
            h2 { "Abilities" }
            p.dim { "Operations this package offers to, or needs from, the system it runs on." }
            @if let Some(reference) = reference {
                // The document renderer escapes published text itself.
                (Html::from_already_escaped(reference.render_html()))
            } @else if unavailable {
                (ui::note(Tone::Warn, "Native reference is temporarily unavailable.", html! {
                    p { "Reload to try again." }
                }))
            } @else {
                p.dim { "No native module reference was published for this package." }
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

                    h4 { "Dependencies (" (closure.dependencies.len()) ")" }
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
                let _ = writeln!(text, "  references    {}", artifact.refs.join(" "));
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
        PackageDocumentationReference {
            package: "nginx".into(),
            version: "1.30.4".into(),
            platform: "x86_64-linux".into(),
            store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nginx-docs.json".into(),
            document_sha256: format!("sha256:{}", "3".repeat(64)),
            nar_hash: format!("sha256:{}", "4".repeat(64)),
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
        assert!(!html.contains("apm install aos-system"));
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
        assert!(package_html.contains("&amp;release=1.0.0"));
        assert!(!package_html.contains("Verified from"));
        assert!(package_html.contains("aria-label=\"Package documentation sections\""));
        assert!(package_html.contains("href=\"#integrity\""));
        assert!(!package_html.contains("HTTP &lt;proxy&gt; service"));
        assert!(package_html.contains("View package documentation →"));
        assert!(
            package_html.find("id=\"versions\"").unwrap()
                < package_html.find("id=\"configure\"").unwrap()
        );
        assert!(!package_html.contains("HTTP <proxy> service"));
        assert!(package_html.contains("/-/docs/nginx/1.30.4/x86_64-linux?digest=sha256%3A"));
        assert!(!package_html.contains("/-/api/v1/documentation/sha256:"));
    }
}
