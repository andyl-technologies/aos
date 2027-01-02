//! Query parameters shared by the public pages.

use super::Rendered;
use crate::web::release_browse::ReleaseContext;

/// Parsed browse query parameters (`?q`/`?filter`/`?sort`/`?dir`/`?page`).
///
/// `q` is the hub-home substring search; the package index uses `filter` (a
/// [`crate::filter`] expression) with `sort`/`dir` column ordering; `page`
/// paginates every list. Built from the raw URL query string by
/// [`BrowseQuery::parse`] (the transport has no typed extractor in the
/// runtime-neutral handlers).
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct BrowseQuery {
    /// Hub-home registries substring search.
    pub q: Option<String>,
    /// Legacy document-local anchor key.
    pub doc_key: Option<String>,
    /// Stable configuration subtree identity.
    pub root: Option<String>,
    /// Documentation folder listing: `all` flattens every option beneath the root.
    pub view: Option<String>,
    /// Release directory filter: first version field (the calendar year).
    pub major: Option<String>,
    /// Release directory filter: second version field (the monthly train).
    pub minor: Option<String>,
    /// Release directory filter: `stable`, `candidate`, `edge`, or `prerelease`.
    pub status: Option<String>,
    /// Exact documented option or guide variant.
    pub entry: Option<String>,
    /// Exact package guide entry anchoring document-scoped navigation.
    pub package_entry: Option<String>,
    /// Ownership scope (`own`, `deps`, or `all`) on package references.
    pub scope: Option<String>,
    /// Package directory display mode (`configurable` or `all`) on `/-/docs`.
    pub show: Option<String>,
    /// Opaque cursor for additional variants at the selected node.
    pub variant_cursor: Option<String>,
    /// Documentation result-kind filter.
    pub kind: Option<String>,
    /// Package-index filter expression.
    pub filter: Option<String>,
    /// Package-index sort column token.
    pub sort: Option<String>,
    /// Package-index sort direction token.
    pub dir: Option<String>,
    /// Requested 1-based page.
    pub page: Option<usize>,
    /// Requested public JSON API page size.
    pub page_size: Option<u32>,
    /// Opaque public JSON API page token.
    pub page_token: Option<String>,
    /// Channel-calculator bucket (`?bucket=`).
    pub bucket: Option<String>,
    /// Exact system-image release filter.
    pub release: Option<String>,
    /// Exact system-image channel filter.
    pub channel: Option<String>,
    /// Exact image or OCI container architecture filter.
    pub architecture: Option<String>,
    /// Exact system-image format filter.
    pub format: Option<String>,
    /// Exact system-image target filter.
    pub target: Option<String>,
    /// Documentation option-path prefix filter.
    pub prefix: Option<String>,
    /// Documentation option owner package or root filter.
    pub owner: Option<String>,
    /// Documentation option type-signature filter.
    #[serde(rename = "type")]
    pub option_type: Option<String>,
    /// Filters options that other packages may extend.
    pub extensible: Option<bool>,
    /// Filters options that are writable (not read-only).
    pub writable: Option<bool>,
    /// Documentation section tab (`all`, `overview`, `abilities`, `options`, or `packages`).
    pub section: Option<String>,
    /// Documentation option visibility filter (`public`, `internal`, or `all`).
    pub visibility: Option<String>,
    /// Ability family filter on `/-/abilities`.
    pub ability: Option<String>,
    /// OS subsystem bucket filter on `/-/abilities`.
    pub subsystem: Option<String>,
    /// Ability role filter (`declares`, `handles`, or `consumes`).
    pub role: Option<String>,
    /// Ability handler status filter (`selected`, `unselected`, or `multi`).
    pub handler: Option<String>,
    /// Source package version for a documentation comparison.
    pub from: Option<String>,
    /// Destination package version for a documentation comparison.
    pub to: Option<String>,
    /// Exact package platform selection.
    pub platform: Option<String>,
    /// Exact package version selection.
    pub version: Option<String>,
    /// Exact OCI repository selected on a public container detail page.
    pub repository: Option<String>,
    /// Exact OCI tag selected on a public container tag page.
    pub tag: Option<String>,
    /// Exact OCI manifest or package-documentation digest selected on a detail page.
    pub digest: Option<String>,
    /// Opaque OCI administration cursor for the next public result page.
    pub cursor: Option<String>,
}

impl BrowseQuery {
    /// Pins an initial preference or commit alias while retaining page filters.
    pub(crate) fn pin_release(&self, path: &str, context: &ReleaseContext) -> Option<Rendered> {
        let release = context.query_value()?;
        if self.release.as_deref() == Some(release) {
            return None;
        }
        let mut selected = self.clone();
        selected.release = Some(release.to_string());
        let Ok(serde_json::Value::Object(fields)) = serde_json::to_value(selected) else {
            return Some(Rendered::ServiceUnavailable);
        };
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in fields {
            match value {
                serde_json::Value::Null => {}
                serde_json::Value::String(value) => {
                    query.append_pair(&key, &value);
                }
                value => {
                    query.append_pair(&key, &value.to_string());
                }
            }
        }
        Some(Rendered::TemporaryRedirect(format!(
            "{path}?{}",
            query.finish()
        )))
    }

    /// Parse the recognized keys from a raw URL query string (`None` when there
    /// is no query); unknown keys are ignored.
    #[must_use]
    pub fn parse(query: Option<&str>) -> Self {
        let mut out = BrowseQuery::default();
        let Some(query) = query else {
            return out;
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "doc_key" => out.doc_key = Some(value.into_owned()),
                "root" => out.root = Some(value.into_owned()),
                "view" => out.view = Some(value.into_owned()),
                "major" => out.major = Some(value.into_owned()),
                "minor" => out.minor = Some(value.into_owned()),
                "status" => out.status = Some(value.into_owned()),
                "entry" => out.entry = Some(value.into_owned()),
                "package_entry" => out.package_entry = Some(value.into_owned()),
                "scope" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(normalized.as_str(), "own" | "deps" | "all") {
                        out.scope = Some(normalized);
                    }
                }
                "show" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(normalized.as_str(), "configurable" | "all") {
                        out.show = Some(normalized);
                    }
                }
                "variant_cursor" => out.variant_cursor = Some(value.into_owned()),
                "q" => out.q = Some(value.into_owned()),
                "kind" => out.kind = Some(value.into_owned()),
                "filter" => out.filter = Some(value.into_owned()),
                "sort" => out.sort = Some(value.into_owned()),
                "dir" => out.dir = Some(value.into_owned()),
                "bucket" => out.bucket = Some(value.into_owned()),
                "release" => out.release = Some(value.into_owned()),
                "channel" => out.channel = Some(value.into_owned()),
                "architecture" => out.architecture = Some(value.into_owned()),
                "format" => out.format = Some(value.into_owned()),
                "target" => out.target = Some(value.into_owned()),
                "prefix" => out.prefix = Some(value.into_owned()),
                "owner" => out.owner = Some(value.into_owned()),
                "type" => out.option_type = Some(value.into_owned()),
                "extensible" => out.extensible = value.parse().ok(),
                "writable" => out.writable = value.parse().ok(),
                "section" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(
                        normalized.as_str(),
                        "all" | "overview" | "abilities" | "options" | "packages"
                    ) {
                        out.section = Some(normalized);
                    }
                }
                "visibility" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(normalized.as_str(), "public" | "internal" | "all") {
                        out.visibility = Some(normalized);
                    }
                }
                "ability" => {
                    let trimmed = value.trim();
                    if is_bounded_identifier(trimmed) {
                        out.ability = Some(trimmed.to_owned());
                    }
                }
                "subsystem" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(
                        normalized.as_str(),
                        "boot"
                            | "services"
                            | "networking"
                            | "storage"
                            | "identity"
                            | "orchestration"
                            | "kernel"
                            | "other"
                    ) {
                        out.subsystem = Some(normalized);
                    }
                }
                "role" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(normalized.as_str(), "declares" | "handles" | "consumes") {
                        out.role = Some(normalized);
                    }
                }
                "handler" => {
                    let normalized = value.trim().to_ascii_lowercase();
                    if matches!(normalized.as_str(), "selected" | "unselected" | "multi") {
                        out.handler = Some(normalized);
                    }
                }
                "from" => out.from = Some(value.into_owned()),
                "to" => out.to = Some(value.into_owned()),
                "platform" => out.platform = Some(value.into_owned()),
                "version" => out.version = Some(value.into_owned()),
                "repository" => out.repository = Some(value.into_owned()),
                "tag" => out.tag = Some(value.into_owned()),
                "digest" => out.digest = Some(value.into_owned()),
                "cursor" => out.cursor = Some(value.into_owned()),
                "page" => out.page = value.parse().ok(),
                "page_size" => out.page_size = value.parse().ok(),
                "page_token" => out.page_token = Some(value.into_owned()),
                _ => {}
            }
        }
        out
    }

    /// The trimmed, non-empty hub-home query, if any.
    pub(crate) fn query(&self) -> Option<&str> {
        self.q.as_deref().map(str::trim).filter(|q| !q.is_empty())
    }

    /// The trimmed, non-empty filter expression, if any.
    pub(crate) fn filter(&self) -> Option<&str> {
        self.filter
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty())
    }

    /// The trimmed, non-empty bucket text, if any.
    pub(crate) fn bucket(&self) -> Option<&str> {
        self.bucket
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty())
    }

    /// The requested 1-based page, clamped to at least 1.
    pub(crate) fn page_number(&self) -> usize {
        self.page.unwrap_or(1).max(1)
    }
}

/// Validates a bounded ASCII browse token (matching the Worker edge-cache
/// token charset).
fn is_bounded_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bounds_section_visibility_and_boolean_doc_filters() {
        let valid = BrowseQuery::parse(Some(
            "release=2026.9.0&section=Options&visibility=INTERNAL&extensible=true&writable=true&owner=@base&prefix=aos.net&q=dns&page=2",
        ));
        assert_eq!(valid.release.as_deref(), Some("2026.9.0"));
        assert_eq!(valid.section.as_deref(), Some("options"));
        assert_eq!(valid.visibility.as_deref(), Some("internal"));
        assert_eq!(valid.extensible, Some(true));
        assert_eq!(valid.writable, Some(true));
        assert_eq!(valid.owner.as_deref(), Some("@base"));
        assert_eq!(valid.prefix.as_deref(), Some("aos.net"));
        assert_eq!(valid.q.as_deref(), Some("dns"));
        assert_eq!(valid.page, Some(2));

        let invalid = BrowseQuery::parse(Some(
            "section=unknown&visibility=hidden&extensible=maybe&writable=nope&scope=secret&show=other",
        ));
        assert!(invalid.section.is_none());
        assert!(invalid.visibility.is_none());
        assert!(invalid.extensible.is_none());
        assert!(invalid.writable.is_none());
        assert!(invalid.scope.is_none());
        assert!(invalid.show.is_none());

        let scoped = BrowseQuery::parse(Some("scope=DEPS&show=ALL"));
        assert_eq!(scoped.scope.as_deref(), Some("deps"));
        assert_eq!(scoped.show.as_deref(), Some("all"));
    }

    #[test]
    fn parse_bounds_ability_explorer_facets() {
        let valid = BrowseQuery::parse(Some(
            "release=2026.9.0&platform=x86_64-linux&view=packages&ability=storageProvisioning&subsystem=Storage&role=HANDLES&handler=MULTI&q=zfs&page=3",
        ));
        assert_eq!(valid.release.as_deref(), Some("2026.9.0"));
        assert_eq!(valid.platform.as_deref(), Some("x86_64-linux"));
        assert_eq!(valid.view.as_deref(), Some("packages"));
        assert_eq!(valid.ability.as_deref(), Some("storageProvisioning"));
        assert_eq!(valid.subsystem.as_deref(), Some("storage"));
        assert_eq!(valid.role.as_deref(), Some("handles"));
        assert_eq!(valid.handler.as_deref(), Some("multi"));
        assert_eq!(valid.q.as_deref(), Some("zfs"));
        assert_eq!(valid.page, Some(3));

        let long_ability = format!("ability={}", "a".repeat(65));
        assert!(BrowseQuery::parse(Some(&long_ability)).ability.is_none());

        let invalid = BrowseQuery::parse(Some(
            "ability=bad/slash&subsystem=unknown&role=admin&handler=maybe",
        ));
        assert!(invalid.ability.is_none());
        assert!(invalid.subsystem.is_none());
        assert!(invalid.role.is_none());
        assert!(invalid.handler.is_none());
    }
}
