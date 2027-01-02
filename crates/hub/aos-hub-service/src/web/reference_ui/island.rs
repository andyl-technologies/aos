//! Bounded, CSP-safe JSON schema islands for reference pages.
//!
//! Reference pages (`/-/docs/<pkg>/<ver>/<platform>`, `/-/packages/<pkg>`, and
//! `/-/abilities`) emit a single `<script type="application/json" id="ref-page-data">`
//! data island scoped strictly to the currently rendered paginated slice.
//!
//! The island is pure passive data:
//!
//! - It never executes under `default-src 'self'; frame-ancestors 'none'`.
//! - Every `</`, `<!--`, `-->`, `<script`, and JS line-separator sequence is
//!   escaped so untrusted package prose or option names can never break out of
//!   the `<script>` element while remaining valid RFC 8259 JSON.
//! - Repeated [`OptionType`] schemas are deduplicated into a per-page
//!   `typeTable` and serialized output is hard-bounded by
//!   [`MAX_PAGE_DATA_ISLAND_BYTES`] so public SSR pages stay comfortably within
//!   the edge-cache HTML budget.

use std::collections::BTreeSet;

use aos_module_docs::Visibility;
use aos_module_docs::runtime::{
    ModuleReference, ModuleRequirement, NativeOption, OperationReference, OsRelease, OsRequirement,
};
use aos_module_format::OptionType;
use maud::{Html, html};
use serde::Serialize;

use super::{operation_anchor, option_anchor};

/// Hard ceiling (48 KiB) on the serialized JSON inside `#ref-page-data`.
///
/// Paginated reference slices with deduplicated `typeTable` entries stay well
/// below this cap in ordinary releases; pathological deeply nested schemas trim
/// trailing slice entries and set `truncated: true` so the surrounding HTML
/// document stays within the 250 KiB target and 1 MiB Worker edge-cache ceiling.
pub const MAX_PAGE_DATA_ISLAND_BYTES: usize = 48 * 1024;

/// Schema version tag emitted in every `#ref-page-data` island.
pub const REFERENCE_PAGE_DATA_SCHEMA: &str = "aos.hub.reference_page_data.v1";

/// Identifies which reference surface emitted the data island.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PageDataKind {
    /// Two-pane package reference workspace (`/-/docs/<pkg>/<ver>/<platform>`).
    Docs,
    /// Package detail page (`/-/packages/<pkg>`).
    Package,
    /// Release-wide capability explorer (`/-/abilities`).
    Abilities,
}

/// Compact package, OS, and requirement metadata carried in `#ref-page-data`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IslandPackageMeta {
    /// Package name.
    pub name: String,
    /// Package version, when resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Target platform triple, when resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// OS release identity declared by the reference, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_release: Option<OsRelease>,
    /// OS version requirements declared by the reference.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub os_requirements: Vec<OsRequirement>,
    /// Module version requirements declared by the reference.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub module_requirements: Vec<ModuleRequirement>,
    /// Distinct ability families declared or used by this package reference.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ability_families: Vec<String>,
}

impl IslandPackageMeta {
    /// Projects bounded package and compatibility metadata from a checked
    /// [`ModuleReference`].
    #[must_use]
    pub fn from_reference(
        name: &str,
        version: Option<&str>,
        platform: Option<&str>,
        reference: &ModuleReference,
    ) -> Self {
        Self {
            name: name.to_owned(),
            version: version.map(str::to_owned),
            platform: platform.map(str::to_owned),
            os_release: reference.os_release.clone(),
            os_requirements: reference.os_requirements.clone(),
            module_requirements: reference.module_requirements.clone(),
            ability_families: reference.abilities.keys().cloned().collect(),
        }
    }
}

/// One option schema entry serialized for the interactive typed composer.
///
/// Repeated option types reference [`ReferencePageData::type_table`] via
/// `type_idx`, keeping 150-option pages compact without losing schema fidelity.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IslandOption {
    /// Dotted display path matching `<details data-ref-path="...">`.
    #[serde(rename = "p")]
    pub dotted_path: String,
    /// Exact path segments when any segment contains a literal `.` (otherwise
    /// `ref-composer.js` splits `p` on `.`).
    #[serde(rename = "s", skip_serializing_if = "Option::is_none")]
    pub segments: Option<Vec<String>>,
    /// Exact DOM id (`opt-doc:…`) when segments contain `.` and could collide.
    #[serde(rename = "id", skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    /// Declaring owner when it differs from the page's primary package.
    #[serde(rename = "o", skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Index into [`ReferencePageData::type_table`] (omitted when 0).
    #[serde(rename = "t", skip_serializing_if = "is_zero")]
    pub type_idx: usize,
    /// Whether external definitions are rejected.
    #[serde(rename = "r", skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Whether other modules may extend this option.
    #[serde(rename = "x", skip_serializing_if = "is_false")]
    pub extensible: bool,
    /// Whether the module authors a default (value intentionally not fabricated).
    #[serde(rename = "d", skip_serializing_if = "is_false")]
    pub has_default: bool,
    /// Non-public visibility label (`"internal"`), omitted when `"public"`.
    #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
    pub visibility: Option<&'static str>,
}

/// One ability operation schema entry serialized for the effect stub builder.
#[derive(Clone, Debug, Serialize)]
pub struct IslandOperation {
    /// Exact DOM id (`op-doc:…` or `op-r{idx}-{seq}`) matching the rendered drawer.
    #[serde(rename = "id")]
    pub dom_id: String,
    /// Ability namespace.
    #[serde(rename = "ab")]
    pub ability: String,
    /// Operation name within the ability.
    #[serde(rename = "op")]
    pub name: String,
    /// Owning package coordinate when rendered in a cross-package view.
    #[serde(rename = "pkg", skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Owning package version when different from page-level version.
    #[serde(rename = "ver", skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Whether a handler was selected in this evaluated fixed point.
    #[serde(rename = "ha", skip_serializing_if = "is_false")]
    pub handler_available: bool,
    /// Whether multiple distinct handlers exist across the release or sources.
    #[serde(rename = "mp", skip_serializing_if = "is_false")]
    pub multi_provider: bool,
    /// Unique owners declaring input or result contracts.
    #[serde(rename = "dec", skip_serializing_if = "Vec::is_empty")]
    pub declarers: Vec<String>,
    /// Unique owners providing handlers.
    #[serde(rename = "h", skip_serializing_if = "Vec::is_empty")]
    pub handlers: Vec<String>,
    /// Index into [`ReferencePageData::type_table`] for the complete input schema.
    #[serde(rename = "t", skip_serializing_if = "is_zero")]
    pub input_type_idx: usize,
    /// Input paths declaring authored defaults without fabricating values.
    #[serde(rename = "def", skip_serializing_if = "Vec::is_empty")]
    pub input_defaults: Vec<Vec<String>>,
}

/// Complete bounded JSON island emitted as `#ref-page-data` on reference pages.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferencePageData {
    /// Fixed schema discriminator ([`REFERENCE_PAGE_DATA_SCHEMA`]).
    pub schema: &'static str,
    /// Which reference surface produced this island.
    pub page_kind: PageDataKind,
    /// Registry path slug.
    pub slug: String,
    /// Selected release semver, when pinned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// Selected package name, when scoped to a package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Selected package version, when scoped to a package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Selected target platform, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Verified document or release-graph SHA-256 digest, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// True only when entries had to be trimmed to respect the byte ceiling.
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// Optional package and compatibility metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_meta: Option<IslandPackageMeta>,
    /// Deduplicated portable [`OptionType`] schemas referenced by options and
    /// operations on this page.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub type_table: Vec<OptionType>,
    /// Option schemas for the currently rendered paginated slice only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<IslandOption>,
    /// Operation schemas for the currently rendered paginated slice only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<IslandOperation>,
}

impl ReferencePageData {
    /// Creates an empty page-data island for `page_kind` and `slug`.
    #[must_use]
    pub fn new(page_kind: PageDataKind, slug: &str) -> Self {
        Self {
            schema: REFERENCE_PAGE_DATA_SCHEMA,
            page_kind,
            slug: slug.to_owned(),
            release: None,
            package: None,
            version: None,
            platform: None,
            digest: None,
            truncated: false,
            package_meta: None,
            type_table: Vec::new(),
            options: Vec::new(),
            operations: Vec::new(),
        }
    }

    /// Interns `option_type` into `self.type_table` and returns its index.
    pub fn intern_type(&mut self, option_type: &OptionType) -> usize {
        if let Some(pos) = self.type_table.iter().position(|ty| ty == option_type) {
            return pos;
        }
        let idx = self.type_table.len();
        self.type_table.push(option_type.clone());
        idx
    }

    /// Appends one rendered [`NativeOption`] from the active page slice.
    pub fn push_option(&mut self, option: &NativeOption) {
        let type_idx = self.intern_type(&option.option_type);
        let has_dotted_segment = option.path.iter().any(|segment| segment.contains('.'));
        let owner =
            (self.package.as_deref() != Some(option.owner.as_str())).then(|| option.owner.clone());
        let visibility = match option.visibility {
            Visibility::Public => None,
            Visibility::Internal => Some("internal"),
            Visibility::Hidden => Some("hidden"),
        };
        self.options.push(IslandOption {
            dotted_path: option.path.join("."),
            segments: has_dotted_segment.then(|| option.path.clone()),
            anchor: has_dotted_segment.then(|| option_anchor(&option.path)),
            owner,
            type_idx,
            read_only: option.read_only,
            extensible: option.extensible,
            has_default: option.has_default,
            visibility,
        });
    }

    /// Appends one rendered [`OperationReference`] from the active page slice.
    #[allow(clippy::too_many_arguments)]
    pub fn push_operation(
        &mut self,
        dom_id: Option<String>,
        ability: &str,
        name: &str,
        operation: &OperationReference,
        package: Option<&str>,
        version: Option<&str>,
        multi_provider: bool,
    ) {
        let input_type_idx = self.intern_type(&operation.input_type);
        let declarers: Vec<String> = operation
            .sources
            .input
            .iter()
            .chain(&operation.sources.result)
            .map(|source| source.owner.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let handlers: Vec<String> = operation
            .sources
            .handler
            .iter()
            .map(|source| source.owner.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let is_multi = multi_provider || handlers.len() > 1;
        let pkg_field = package
            .filter(|value| self.package.as_deref() != Some(*value))
            .map(str::to_owned);
        let ver_field = version
            .filter(|value| self.version.as_deref() != Some(*value))
            .map(str::to_owned);

        self.operations.push(IslandOperation {
            dom_id: dom_id.unwrap_or_else(|| operation_anchor(ability, name)),
            ability: ability.to_owned(),
            name: name.to_owned(),
            package: pkg_field,
            version: ver_field,
            handler_available: operation.handler_available,
            multi_provider: is_multi,
            declarers,
            handlers,
            input_type_idx,
            input_defaults: operation.input_defaults.clone(),
        });
    }

    /// Renders `<script type="application/json" id="ref-page-data">` bounded by
    /// [`MAX_PAGE_DATA_ISLAND_BYTES`].
    #[must_use]
    pub fn render_island(&self) -> Html {
        self.render_island_bounded(MAX_PAGE_DATA_ISLAND_BYTES)
    }

    /// Renders `<script type="application/json" id="ref-page-data">` bounded by
    /// an explicit `max_bytes` ceiling.
    #[must_use]
    pub fn render_island_bounded(&self, max_bytes: usize) -> Html {
        let json = self.serialize_bounded(max_bytes);
        html! {
            script id="ref-page-data" type="application/json" { (Html::from_already_escaped(json)) }
        }
    }

    /// Serializes this island safely for HTML embedding, trimming trailing
    /// slice entries if necessary so the result never exceeds `max_bytes`.
    #[must_use]
    pub fn serialize_bounded(&self, max_bytes: usize) -> String {
        if let Ok(encoded) = serialize_safe_json_for_html(self)
            && encoded.len() <= max_bytes
        {
            return encoded;
        }

        let mut trimmed = self.clone();
        trimmed.truncated = true;

        while !trimmed.options.is_empty() || !trimmed.operations.is_empty() {
            if let Ok(encoded) = serialize_safe_json_for_html(&trimmed)
                && encoded.len() <= max_bytes
            {
                return encoded;
            }
            if trimmed.options.len() >= trimmed.operations.len() && !trimmed.options.is_empty() {
                let keep = trimmed.options.len() / 2;
                trimmed.options.truncate(keep);
            } else if !trimmed.operations.is_empty() {
                let keep = trimmed.operations.len() / 2;
                trimmed.operations.truncate(keep);
            }
            trimmed.compact_type_table();
        }

        trimmed.type_table.clear();
        if let Ok(encoded) = serialize_safe_json_for_html(&trimmed)
            && encoded.len() <= max_bytes
        {
            return encoded;
        }

        trimmed.package_meta = None;
        if let Ok(encoded) = serialize_safe_json_for_html(&trimmed)
            && encoded.len() <= max_bytes
        {
            return encoded;
        }

        "{}".to_owned()
    }

    /// Rebuilds `type_table` keeping only entries still referenced after truncation.
    fn compact_type_table(&mut self) {
        let mut remap: Vec<Option<usize>> = vec![None; self.type_table.len()];
        let mut next_table = Vec::new();
        for opt in &mut self.options {
            let old = opt.type_idx;
            if let Some(new_idx) = remap.get(old).copied().flatten() {
                opt.type_idx = new_idx;
            } else if let Some(ty) = self.type_table.get(old) {
                let new_idx = next_table.len();
                next_table.push(ty.clone());
                remap[old] = Some(new_idx);
                opt.type_idx = new_idx;
            }
        }
        for op in &mut self.operations {
            let old = op.input_type_idx;
            if let Some(new_idx) = remap.get(old).copied().flatten() {
                op.input_type_idx = new_idx;
            } else if let Some(ty) = self.type_table.get(old) {
                let new_idx = next_table.len();
                next_table.push(ty.clone());
                remap[old] = Some(new_idx);
                op.input_type_idx = new_idx;
            }
        }
        self.type_table = next_table;
    }
}

/// Serializes `value` as compact RFC 8259 JSON safe to embed verbatim inside an
/// HTML `<script type="application/json">` element.
///
/// Escapes:
/// - `</` as `<\/` (prevents `</script>` breakout)
/// - `<!--` as `\u003c!\u002d\u002d` and `-->` as `--\u003e` (prevents HTML comment state,
///   including overlapping sequences like `<!-->` and `<!--->`)
/// - `<script` (ASCII case-insensitive) as `\u003cscript` (defense in depth)
/// - U+2028 / U+2029 as `\u2028` / `\u2029` (JS line-separator safety)
///
/// # Errors
///
/// Returns an error if `serde_json` cannot serialize `value`.
pub fn serialize_safe_json_for_html<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_string(value)?;
    Ok(escape_json_for_html(&raw))
}

fn escape_json_for_html(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                out.push_str("<\\/");
                i += 2;
                continue;
            }
            if raw[i..].starts_with("<!--") {
                out.push_str("\\u003c!\\u002d\\u002d");
                i += 4;
                continue;
            }
            if raw[i..]
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("<script"))
            {
                out.push_str("\\u003c");
                out.push_str(&raw[i + 1..i + 7]);
                i += 7;
                continue;
            }
        } else if bytes[i] == b'-' && raw[i..].starts_with("-->") {
            out.push_str("--\\u003e");
            i += 3;
            continue;
        } else if bytes[i] == 0xE2 && i + 2 < bytes.len() && bytes[i + 1] == 0x80 {
            if bytes[i + 2] == 0xA8 {
                out.push_str("\\u2028");
                i += 3;
                continue;
            }
            if bytes[i + 2] == 0xA9 {
                out.push_str("\\u2029");
                i += 3;
                continue;
            }
        }

        let ch = raw[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const fn is_false(value: &bool) -> bool {
    !*value
}

const fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_module_format::OptionEnumValue;
    use std::collections::BTreeMap;

    #[test]
    fn safe_json_escapes_script_breakout_and_round_trips_identically() {
        let payload = serde_json::json!({
            "xss": "</script><script>alert(1)</script><ScRiPt>bad</ScRiPt>",
            "comment": "<!-- hidden -->",
            "abrupt_comment": "<!-->",
            "short_comment": "<!--->",
            "nested_comment": "<!---->",
            "lines": "a\u{2028}b\u{2029}c",
            "normal": "aos.services.nginx"
        });

        let escaped = serialize_safe_json_for_html(&payload).expect("serialize");
        assert!(escaped.contains("<\\/script>"));
        assert!(!escaped.to_ascii_lowercase().contains("</script"));
        assert!(!escaped.to_ascii_lowercase().contains("<script"));
        assert!(!escaped.contains("<!--"));
        assert!(!escaped.contains("-->"));
        assert!(!escaped.contains('\u{2028}'));
        assert!(!escaped.contains('\u{2029}'));

        let decoded: serde_json::Value =
            serde_json::from_str(&escaped).expect("escaped JSON must remain valid RFC 8259");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn island_enforces_byte_budget_and_deduplicates_types() {
        let mut data = ReferencePageData::new(PageDataKind::Docs, "acme/main");
        data.release = Some("2026.9.0".into());
        data.package = Some("nginx".into());
        data.version = Some("1.27.0".into());
        data.platform = Some("x86_64-linux".into());

        for idx in 0..80 {
            let opt = NativeOption {
                path: vec!["aos".into(), "nginx".into(), format!("option_{idx:04}")],
                owner: "nginx".into(),
                description: String::new(),
                option_type: OptionType::Enum {
                    values: (0..6)
                        .map(|n| OptionEnumValue {
                            value: format!("choice-{idx}-{n}"),
                        })
                        .collect(),
                },
                visibility: Visibility::Public,
                read_only: false,
                extensible: true,
                has_default: true,
            };
            data.push_option(&opt);
        }

        let bounded = data.serialize_bounded(2048);
        assert!(
            bounded.len() <= 2048,
            "bounded island {} bytes exceeded 2048-byte budget",
            bounded.len()
        );
        let parsed: serde_json::Value = serde_json::from_str(&bounded).expect("valid JSON");
        assert_eq!(parsed["truncated"], serde_json::Value::Bool(true));
        assert_eq!(parsed["schema"], REFERENCE_PAGE_DATA_SCHEMA);
        assert_eq!(parsed["slug"], "acme/main");
        assert!(parsed["options"].as_array().map_or(0, Vec::len) < 80);

        let html = data.render_island_bounded(2048).into_string();
        assert!(html.starts_with("<script id=\"ref-page-data\" type=\"application/json\">"));
        assert!(html.ends_with("</script>"));
    }

    #[test]
    fn island_option_deduplicates_repeated_types_and_preserves_dotted_segments() {
        let mut data = ReferencePageData::new(PageDataKind::Docs, "acme/main");
        data.package = Some("app".into());

        let ty = OptionType::Submodule {
            fields: BTreeMap::from([
                ("token".into(), OptionType::OpaqueReference),
                ("port".into(), OptionType::Port),
            ]),
            open: false,
        };
        let opt_a = NativeOption {
            path: vec!["aos".into(), "app".into(), "secret".into()],
            owner: "app".into(),
            description: "Credential reference".into(),
            option_type: ty.clone(),
            visibility: Visibility::Public,
            read_only: false,
            extensible: false,
            has_default: true,
        };
        let opt_b = NativeOption {
            path: vec!["aos".into(), "my.app".into(), "secret".into()],
            owner: "@base".into(),
            description: "Dotted segment".into(),
            option_type: ty,
            visibility: Visibility::Internal,
            read_only: true,
            extensible: false,
            has_default: false,
        };
        data.push_option(&opt_a);
        data.push_option(&opt_b);

        assert_eq!(data.type_table.len(), 1);
        let json = serialize_safe_json_for_html(&data).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["typeTable"][0]["kind"], "submodule");
        assert_eq!(
            parsed["typeTable"][0]["fields"]["token"]["kind"],
            "opaque-reference"
        );
        assert!(parsed["options"][0].get("t").is_none());
        assert_eq!(parsed["options"][0]["d"], serde_json::Value::Bool(true));
        assert!(parsed["options"][0].get("s").is_none());
        assert_eq!(
            parsed["options"][1]["s"],
            serde_json::json!(["aos", "my.app", "secret"])
        );
        assert_eq!(parsed["options"][1]["o"], "@base");
        assert_eq!(parsed["options"][1]["r"], serde_json::Value::Bool(true));
    }
}
