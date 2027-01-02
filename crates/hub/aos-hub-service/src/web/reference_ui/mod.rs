//! Shared Maud reference UI components for native module documentation.
//!
//! This module provides the typed presentation layer shared by the registry's
//! native reference pages (`/-/abilities`, `/-/docs`,
//! `/-/docs/<pkg>/<ver>/<platform>`, and `/-/packages/<pkg>`):
//!
//! - [`types`] — human-readable [`TypeSignature`] and collapsible
//!   [`TypeInspector`] covering every [`aos_module_format::OptionType`] variant
//!   without raw minified JSON dumps.
//! - [`prose`] — XSS-safe structured prose renderer supporting paragraphs,
//!   inline backtick code, lists, and fenced code blocks.
//! - [`options`] — collapsible [`OptionPrefixTree`] namespace sidebar plus
//!   scannable [`OptionRow`] and [`OptionDrawer`] disclosure cards.
//! - [`abilities`] — scannable [`AbilityOperationRow`] and [`OperationDrawer`]
//!   disclosure cards with role badges, owner matrices, and structured I/O.
//! - [`nav`] — shared [`ReferenceFacetBar`], [`CoordinateHeader`],
//!   [`SectionTabs`], and [`PaginationBar`] controls.
//!
//! Every component emits strictly escaped Maud HTML with zero inline scripts
//! and zero inline `style=` attributes, staying within the Hub's
//! `default-src 'self'; frame-ancestors 'none'` content security policy.

use std::fmt::Write as _;

use maud::{Html, html};

use super::browse_pages::query_string;
use super::console_render::urlencode;

pub mod abilities;
pub mod island;
pub mod nav;
pub mod options;
pub mod prose;
pub mod types;

pub use abilities::{AbilityOperationRow, OperationDrawer};
pub use island::{
    IslandOperation, IslandOption, IslandPackageMeta, MAX_PAGE_DATA_ISLAND_BYTES, PageDataKind,
    REFERENCE_PAGE_DATA_SCHEMA, ReferencePageData, serialize_safe_json_for_html,
};
pub use nav::{
    ActiveFilterChip, CoordinateHeader, FacetOption, FacetSelect, PaginationBar, PlatformLink,
    QuickAction, ReferenceFacetBar, SectionTab, SectionTabs,
};
pub use options::{OptionDrawer, OptionPrefixTree, OptionRow, PrefixNode};
pub use prose::{render_prose, summary_line};
pub use types::{TypeInspector, TypeSignature, format_inline_type, is_compound};

/// Coordinate and registry context threaded through reference UI components.
///
/// Components use this to construct release-pinned package links, deep links
/// into exact signed reference documents, and quiet chips for environment
/// owners such as `@base`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReferenceContext<'a> {
    /// Registry path slug (for example `andyl/aos` or `acme/main`).
    pub slug: &'a str,
    /// Selected release semver when pinned.
    pub release: Option<&'a str>,
    /// Current package name when viewing a package or coordinate reference.
    pub package: Option<&'a str>,
    /// Current package version when viewing a coordinate reference.
    pub version: Option<&'a str>,
    /// Current target platform (for example `x86_64-linux`).
    pub platform: Option<&'a str>,
    /// Verified SHA-256 document digest when viewing an immutable reference.
    pub digest: Option<&'a str>,
}

impl<'a> ReferenceContext<'a> {
    /// Creates a context scoped to a registry slug with no coordinate fields set.
    #[must_use]
    pub fn new(slug: &'a str) -> Self {
        Self {
            slug,
            release: None,
            package: None,
            version: None,
            platform: None,
            digest: None,
        }
    }

    /// Attaches a release semver to the context.
    #[must_use]
    pub fn with_release(mut self, release: Option<&'a str>) -> Self {
        self.release = release;
        self
    }

    /// Attaches a package coordinate `(package, version, platform)`.
    #[must_use]
    pub fn with_coordinate(
        mut self,
        package: &'a str,
        version: &'a str,
        platform: &'a str,
    ) -> Self {
        self.package = Some(package);
        self.version = Some(version);
        self.platform = Some(platform);
        self
    }

    /// Attaches the verified document digest.
    #[must_use]
    pub fn with_digest(mut self, digest: Option<&'a str>) -> Self {
        self.digest = digest;
        self
    }

    /// Builds a release-pinned package page link (`/{slug}/-/packages/{owner}?release={r}`).
    #[must_use]
    pub fn package_href(&self, owner: &str) -> String {
        let base = format!("/{}/-/packages/{}", self.slug, urlencode(owner));
        match self.release {
            Some(release) if !release.is_empty() => {
                format!("{base}?release={}", urlencode(release))
            }
            _ => base,
        }
    }

    /// Builds a deep link to an exact package reference document with optional fragment.
    #[must_use]
    pub fn docs_href(
        &self,
        package: &str,
        version: &str,
        platform: &str,
        digest: Option<&str>,
        anchor: Option<&str>,
    ) -> String {
        let base = format!(
            "/{}/-/docs/{}/{}/{}",
            self.slug,
            urlencode(package),
            urlencode(version),
            urlencode(platform),
        );
        let query = query_string(&[
            ("release", self.release.filter(|value| !value.is_empty())),
            ("digest", digest.filter(|value| !value.is_empty())),
        ]);
        let mut out = if query.is_empty() {
            base
        } else {
            format!("{base}?{query}")
        };
        if let Some(fragment) = anchor.filter(|value| !value.is_empty()) {
            out.push('#');
            out.push_str(fragment);
        }
        out
    }

    /// Builds a deep link to the coordinate held by this context, when complete.
    #[must_use]
    pub fn current_docs_href(&self, anchor: Option<&str>) -> Option<String> {
        let package = self.package?;
        let version = self.version?;
        let platform = self.platform?;
        Some(self.docs_href(package, version, platform, self.digest, anchor))
    }

    /// Renders an owner as either a package link or a quiet environment chip.
    ///
    /// Owners prefixed with `@` (such as `@base`) are environment-provided
    /// modules rather than published registry packages, so they never render
    /// dead package links.
    #[must_use]
    pub fn owner_chip(&self, owner: &str) -> Html {
        if owner.starts_with('@') {
            let title = if owner == "@base" {
                "Base OS module declarations"
            } else {
                "Environment module declarations"
            };
            html! {
                span.ref-owner.ref-owner-env title=(title) { (owner) }
            }
        } else {
            let href = self.package_href(owner);
            html! {
                a.ref-owner.ref-owner-pkg href=(href) { (owner) }
            }
        }
    }
}

/// Returns a stable, collision-free `opt-…` HTML anchor for an option path.
///
/// Segments are length-framed before delegating to
/// [`aos_module_docs::documentation_anchor`] so literal dots or punctuation in
/// a dynamic segment never collide with dotted parent paths.
#[must_use]
pub fn option_anchor(path: &[String]) -> String {
    let mut framed = String::new();
    for segment in path {
        let _ = write!(framed, "{}:{segment}", segment.len());
    }
    format!(
        "opt-{}",
        aos_module_docs::documentation_anchor("option", &framed)
    )
}

/// Returns a stable, collision-free `op-…` HTML anchor for an ability operation.
///
/// Length framing prevents `("a.b", "c")` and `("a", "b.c")` from colliding.
#[must_use]
pub fn operation_anchor(ability: &str, operation: &str) -> String {
    let framed = format!("{}:{ability}{operation}", ability.len());
    format!(
        "op-{}",
        aos_module_docs::documentation_anchor("operation", &framed)
    )
}

/// Returns a stable `ab-…` HTML anchor for an ability section.
#[must_use]
pub fn ability_anchor(ability: &str) -> String {
    format!(
        "ab-{}",
        aos_module_docs::documentation_anchor("ability", ability)
    )
}

/// Returns a stable `own-…` HTML anchor for a module owner section.
#[must_use]
pub fn owner_anchor(owner: &str) -> String {
    format!(
        "own-{}",
        aos_module_docs::documentation_anchor("owner", owner)
    )
}

/// Returns a stable `pkg-…` HTML anchor for a package entry within an index.
#[must_use]
pub fn package_anchor(package: &str) -> String {
    format!(
        "pkg-{}",
        aos_module_docs::documentation_anchor("package", package)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchors_are_stable_prefixed_and_collision_free() {
        let a = option_anchor(&["aos".into(), "foo.bar".into(), "baz".into()]);
        let b = option_anchor(&["aos".into(), "foo".into(), "bar.baz".into()]);
        assert!(a.starts_with("opt-doc:"));
        assert!(b.starts_with("opt-doc:"));
        assert_ne!(a, b);
        assert_eq!(
            a,
            option_anchor(&["aos".into(), "foo.bar".into(), "baz".into()])
        );

        let op_a = operation_anchor("a.b", "c");
        let op_b = operation_anchor("a", "b.c");
        assert!(op_a.starts_with("op-doc:"));
        assert!(op_b.starts_with("op-doc:"));
        assert_ne!(op_a, op_b);

        assert!(ability_anchor("service").starts_with("ab-doc:"));
        assert!(owner_anchor("@base").starts_with("own-doc:"));
        assert!(package_anchor("nginx").starts_with("pkg-doc:"));
    }

    #[test]
    fn context_links_packages_and_keeps_environment_owners_unlinked() {
        let ctx = ReferenceContext::new("andyl/aos")
            .with_release(Some("2026.9.0"))
            .with_coordinate("nginx", "1.27.0", "x86_64-linux")
            .with_digest(Some("sha256:abcd"));

        assert_eq!(
            ctx.package_href("systemd"),
            "/andyl/aos/-/packages/systemd?release=2026.9.0"
        );
        assert_eq!(
            ctx.current_docs_href(Some("op-123")).as_deref(),
            Some(
                "/andyl/aos/-/docs/nginx/1.27.0/x86_64-linux?release=2026.9.0&digest=sha256%3Aabcd#op-123"
            )
        );

        let base_chip = ctx.owner_chip("@base").into_string();
        assert!(base_chip.contains("<span"));
        assert!(base_chip.contains("@base"));
        assert!(!base_chip.contains("href="));

        let pkg_chip = ctx.owner_chip("systemd").into_string();
        assert!(pkg_chip.contains("href=\"/andyl/aos/-/packages/systemd?release=2026.9.0\""));
        assert!(pkg_chip.contains(">systemd</a>"));
    }

    #[cfg(feature = "embedded-assets")]
    #[test]
    fn static_assets_provide_reference_ui_styles_and_strict_csp_hooks() {
        let css = crate::web::assets::STYLESHEET;
        assert!(css.contains(".ref-layout"));
        assert!(css.contains(".ref-option"));
        assert!(css.contains(".ref-op"));
        assert!(css.contains(".ref-doc-card"));
        assert!(css.contains(".ref-inline-cta"));
        assert!(css.contains(".ref-composer"));
        assert!(css.contains(".ref-cursor"));
        assert!(css.contains("@media (max-width: 60rem)"));
        assert!(!css.contains(".doc-browser"));
        assert!(!css.contains(".doc-layout"));
        assert!(!css.contains(".doc-folder-table"));

        let js = crate::web::assets::APP_JS;
        assert!(js.contains("[data-ref-scope]"));
        assert!(js.contains("[data-ref-local-filter]"));
        assert!(js.contains("data-ref-total"));
        assert!(js.contains("!isCapped"));
        assert!(js.contains(" (preview)."));
        assert!(js.contains(" shown ("));
        assert!(js.contains("querySelectorAll(\"[data-ref-local-filter]\")"));
        assert!(js.contains("getBoundingClientRect()"));
        assert!(js.contains("[data-ref-tree-filter]"));
        assert!(js.contains("[data-ref-toggle-all]"));
        assert!(js.contains("[data-copy-anchor]"));
        assert!(js.contains("IntersectionObserver"));
        assert!(js.contains("ref-cursor"));
        assert!(js.contains("data-ref-kind") && js.contains("!== \"option\""));
        assert!(js.contains("decodeOptionAnchorPath"));
        assert!(js.contains("isTypingTarget"));
        assert!(!js.contains("eval("));

        let composer_js = crate::web::assets::REF_COMPOSER_JS;
        for variant in [
            "\"bool\"",
            "\"integer\"",
            "\"unsigned\"",
            "\"port\"",
            "\"string\"",
            "\"path\"",
            "\"duration\"",
            "\"cidr\"",
            "\"opaque-reference\"",
            "\"artifact-reference\"",
            "\"json\"",
            "\"enum\"",
            "\"nullable\"",
            "\"optional\"",
            "\"list\"",
            "\"set\"",
            "\"attrs-of\"",
            "\"map\"",
            "\"submodule\"",
            "\"record\"",
            "\"document-record\"",
            "\"tagged-union\"",
            "\"disjoint-union\"",
            "\"one-of\"",
            "\"refined\"",
            "local-key-v1",
            "qualified-name-v1",
            "execution-path-v1",
            "relative-path-v1",
            "apm credential encrypt ",
            "NIX_RESERVED_KEYWORDS",
            "store_path",
            "nar_hash",
            "closure",
        ] {
            assert!(
                composer_js.contains(variant),
                "ref-composer.js missing support for {variant}"
            );
        }
        assert!(!composer_js.contains("eval("));
        assert!(!composer_js.contains("new Function"));
        assert!(!composer_js.contains(".innerHTML"));

        let tray_js = crate::web::assets::REF_TRAY_JS;
        assert!(tray_js.contains("aos-hub:system-tray:v1:"));
        assert!(tray_js.contains("aos-hub:snapshot-overlay:v1"));
        assert!(tray_js.contains("[data-registry-slug]"));
        assert!(tray_js.contains("URL.createObjectURL"));
        assert!(tray_js.contains("aos image download"));
        assert!(tray_js.contains("aos vm run ./aos.qcow2 --host-config ./host.nix"));
        assert!(tray_js.contains("aos container pull <OCI_AUTHORITY>/<repository>:"));
        assert!(tray_js.contains("data-ref-composer-valid"));
        assert!(tray_js.contains("lastIndexOf(\".\")"));
        assert!(!tray_js.contains("aos vm run --registry"));
        assert!(!tray_js.contains("eval("));
        assert!(!tray_js.contains("new Function"));
        assert!(!tray_js.contains(".innerHTML"));

        let snapshot_js = crate::web::assets::REF_SNAPSHOT_JS;
        assert!(snapshot_js.contains("Local only · Never uploaded"));
        assert!(snapshot_js.contains("aos.module.documentation"));
        assert!(snapshot_js.contains("aos.package.transaction"));
        assert!(snapshot_js.contains("NativeDeploymentReport"));
        assert!(snapshot_js.contains("aos-hub:snapshot-overlay:v1"));
        assert!(!snapshot_js.contains("eval("));
        assert!(!snapshot_js.contains("new Function"));
        assert!(!snapshot_js.contains(".innerHTML"));
    }
}
