//! No-JS HTML rendering for the shared browse pages.
//!
//! The browse UI uses one renderer so the native hub and the Cloudflare Worker
//! render it from a single code path. These builders are **transport- and
//! task-local-free**: the masthead brand and the signed-in email (the login
//! indicator) are passed explicitly via [`PageChrome`] rather than read from a
//! task-local, so the module compiles to `wasm32-unknown-unknown` (no `axum`,
//! no `tokio`, no `std::fs`).
//!
//! Every page renders from the `aos.hub.v1` read shapes the
//! [`RpcService`](crate::service::RpcService) returns ([`aos_hub_api`] structs)
//! — the same data the JSON read API serializes — and is a complete document
//! built by [`page`]: a masthead with the brand, a breadcrumb trail, and the
//! optional session indicator; the body; and a footer state line carrying the
//! surface commit and index freshness. No stylesheet link to a third-party CDN
//! — every asset is first-party; the layout is one that `curl` and `lynx`
//! render as real content.
//!
//! The pure primitives — [`escape`], [`table`], [`human_size`],
//! [`key_fingerprint`] — are byte-compatible with the native hub's richer
//! `ui::render` so the two surfaces render identically.

use std::fmt::Write as _;

use aos_hub_ui::{AUTHENTICATED_PRIMARY_NAVIGATION, HashPresentation};

/// Renders the canonical signed-in masthead links.
pub(crate) fn authenticated_navigation() -> String {
    AUTHENTICATED_PRIMARY_NAVIGATION
        .iter()
        .map(|item| {
            format!(
                "<a href=\"{}\">{}</a>",
                escape(item.href),
                escape(item.label)
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Renders shared site identity, navigation, and an accessible breadcrumb trail.
pub(crate) fn masthead(
    brand: &str,
    tagline: &str,
    crumbs: &[(String, String)],
    session: &str,
) -> String {
    // Add shared icons here so every server-rendered session variant agrees.
    let mut session = session.to_string();
    for href in [
        "/",
        "/-/caches",
        "/-/orgs",
        "/-/instance",
        "/-/account",
        "/login",
        "/logout",
    ] {
        let icon = aos_hub_ui::navigation_icon_path(href);
        session = session.replace(
            &format!("href=\"{href}\">"),
            &format!("href=\"{href}\"><svg class=\"menu-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{icon}\"/></svg>"),
        );
    }

    let brand = if brand.is_empty() { "AOS Hub" } else { brand };
    let mut html = format!(
        "<header class=\"masthead\"><div class=\"masthead-bar\">\
         <div class=\"masthead-identity\"><a class=\"brand\" href=\"/\">{}</a>",
        escape(brand)
    );
    if !tagline.is_empty() {
        let _ = write!(html, "<span class=\"tagline\">{}</span>", escape(tagline));
    }
    html.push_str("</div>");

    if !crumbs.is_empty() {
        html.push_str("<nav class=\"crumbs\" aria-label=\"Breadcrumb\"><ol>");
        for (index, (href, label)) in crumbs.iter().enumerate() {
            let current = if index + 1 == crumbs.len() {
                " aria-current=\"page\""
            } else {
                ""
            };
            if href.is_empty() {
                let _ = write!(html, "<li><span{current}>{}</span></li>", escape(label));
            } else {
                let _ = write!(
                    html,
                    "<li><a href=\"{}\"{current}>{}</a></li>",
                    escape(href),
                    escape(label)
                );
            }
        }
        html.push_str("</ol></nav>");
    }

    let _ = write!(
        html,
        "<details class=\"masthead-menu\"><summary aria-label=\"Menu\"><span class=\"hamburger\" aria-hidden=\"true\"><span></span><span></span><span></span></span></summary>{session}</details></div></header>"
    );
    html
}

/// The masthead chrome threaded into every page by the deploying shell.
///
/// Replaces the native hub's task-local session lookup and global brand
/// `OnceLock`: the shell (native hub or Worker) supplies the per-request
/// signed-in email and the operator-configured brand explicitly, keeping the
/// renderer a pure function of its inputs and wasm-clean. The Worker passes
/// `session_email: None` (anonymous public browse only); the native hub threads
/// the email resolved by its session middleware.
#[derive(Debug, Default, Clone)]
pub struct PageChrome {
    /// The signed-in user's email, or `None` for an anonymous visitor.
    ///
    /// When set, the masthead shows the email and a log-out link; when `None`
    /// it shows a "log in" link.
    pub session_email: Option<String>,
    /// The operator-configured masthead brand (company/instance name).
    ///
    /// When empty, the masthead uses "AOS Hub" and titles default
    /// to `"<page> — AOS Hub"`; when set, the brand leads the masthead
    /// and titles every page.
    pub brand: String,
}

impl PageChrome {
    /// The `<title>` text: `"<page> — <brand>"`, or `"<page> — AOS Hub"`
    /// when no brand is configured.
    fn page_title(&self, title: &str) -> String {
        if self.brand.is_empty() {
            format!("{} — AOS Hub", escape(title))
        } else {
            format!("{} — {}", escape(title), escape(&self.brand))
        }
    }

    /// The right-hand masthead session indicator.
    ///
    /// Renders the signed-in email plus a log-out link, or a "log in" link for
    /// an anonymous visitor. Always leads with a "registries" home link.
    fn session_span(&self) -> String {
        match &self.session_email {
            Some(email) => format!(
                "<nav class=\"session\" aria-label=\"Account navigation\">\
                 {}<span class=\"who\">{}</span>\
                 <a href=\"/logout\">log out</a></nav>",
                authenticated_navigation(),
                escape(email),
            ),
            None => "<nav class=\"session\" aria-label=\"Account navigation\">\
                     <a href=\"/\">registries</a>\
                     <a class=\"session-action\" href=\"/login\">log in</a></nav>"
                .to_string(),
        }
    }
}

/// Index freshness and surface metadata for the footer state line.
#[derive(Debug, Clone, Default)]
pub struct IndexInfo {
    /// `fresh` | `indexing` | `stale` | `failed` | `partial`.
    pub state: String,
    /// The registry's description from its committed `registry.toml`.
    pub description: Option<String>,
    /// The surface commit the index was built from.
    pub last_indexed_commit: Option<String>,
    /// Unix time of the last successful index.
    pub indexed_at: Option<i64>,
}

/// Escape text for HTML element and attribute contexts.
#[must_use]
pub fn escape(text: &str) -> String {
    aos_core::text::escape_html(text)
}

/// Format a byte count for humans (binary units, one decimal).
#[must_use]
pub fn human_size(bytes: u64) -> String {
    aos_core::fmt::format_bytes_iec(bytes)
}

/// The ssh-keygen-style SHA-256 fingerprint of a base64 key blob.
///
/// Decodes `b64`, hashes the raw blob, and renders `SHA256:<base64-no-pad>`
/// (the form `ssh-keygen -lf` prints). Invalid base64 falls back to hashing the
/// raw string so every anchor still gets a stable fingerprint.
#[must_use]
pub fn key_fingerprint(b64: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .unwrap_or_else(|_| b64.as_bytes().to_vec());
    let digest = sha2::Sha256::digest(&blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// Render a table from a header row and pre-escaped body rows.
///
/// Cells in `rows` are inserted as-is so callers can embed links; callers must
/// escape all dynamic text via [`escape`].
#[must_use]
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let subject = headers.first().copied().unwrap_or("Data");
    let label = format!("{subject} table");
    let mut out = format!(
        "<div class=\"table-scroll\" role=\"region\" aria-label=\"{}\" tabindex=\"0\">\
         <table>\n<caption class=\"visually-hidden\">{}</caption><thead><tr>",
        escape(&format!("Scrollable {label}")),
        escape(&label),
    );
    for header in headers {
        let _ = write!(out, "<th scope=\"col\">{}</th>", escape(header));
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            let _ = write!(out, "<td>{cell}</td>");
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table></div>\n");
    out
}

/// Renders one hash using the shared compact, tooltip, and copy treatment.
///
/// The complete value remains in the document and is exposed by the
/// progressive-enhancement bundle on hover, focus, and copy.
#[must_use]
pub fn hash_value(value: &str) -> String {
    hash_value_with_link(value, None)
}

/// Renders one compact hash whose pill links to `href` while copy stays local.
#[must_use]
pub fn hash_value_link(value: &str, href: &str) -> String {
    hash_value_with_link(value, Some(href))
}

fn hash_value_with_link(value: &str, href: Option<&str>) -> String {
    let presentation = HashPresentation::new(value);
    compact_value(presentation.full, &presentation.compact, "hash", href)
}

/// Renders a trust key as a compact, copyable pill that emphasizes its tail.
///
/// Trust-key names and algorithms are usually identical within one roster, so
/// the trailing key material is more useful for distinguishing adjacent rows.
#[must_use]
pub fn trust_key_value(value: &str) -> String {
    const VISIBLE_TAIL_CHARACTERS: usize = 12;

    let character_count = value.chars().count();
    let compact = if character_count > VISIBLE_TAIL_CHARACTERS {
        let tail = value
            .chars()
            .skip(character_count - VISIBLE_TAIL_CHARACTERS)
            .collect::<String>();
        format!("…{tail}")
    } else {
        value.to_string()
    };

    compact_value(value, &compact, "trust key", None)
}

fn compact_value(full: &str, compact: &str, kind: &str, href: Option<&str>) -> String {
    let content = format!(
        "<code aria-label=\"{}\">{}</code>\
         <span class=\"hash-tooltip\" role=\"tooltip\">{}</span>",
        escape(full),
        escape(compact),
        escape(full),
    );
    let identity = match href {
        Some(href) => format!(
            "<a class=\"hash-value\" data-hash-value=\"{}\" href=\"{}\">{content}</a>",
            escape(full),
            escape(href),
        ),
        None => format!(
            "<span class=\"hash-value\" data-hash-value=\"{}\" tabindex=\"0\">\
             {content}</span>",
            escape(full),
        ),
    };
    format!(
        "<span class=\"hash-control\">{}\
         <button type=\"button\" class=\"hash-copy\" data-copy-value=\"{}\" \
         aria-label=\"Copy full {}\" title=\"Copy full {}\">\
         <svg class=\"hash-copy-icon\" aria-hidden=\"true\" viewBox=\"0 0 16 16\">\
         <rect x=\"5.5\" y=\"5.5\" width=\"7\" height=\"7\" rx=\"1\"/>\
         <path d=\"M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2\"/>\
         </svg><svg class=\"hash-copy-done\" aria-hidden=\"true\" viewBox=\"0 0 16 16\">\
         <path d=\"m3 8 3 3 7-7\"/></svg></button></span>",
        identity,
        escape(full),
        escape(kind),
        escape(kind),
    )
}

/// Render a complete page in the shared layout.
///
/// `crumbs` is the masthead trail as `(href, label)` pairs; the final crumb is
/// the current page (an empty href renders unlinked). `chrome` carries the
/// masthead brand and the session indicator; the footer carries the surface
/// commit and index freshness from `index`.
#[must_use]
pub fn page(
    chrome: &PageChrome,
    title: &str,
    crumbs: &[(String, String)],
    body: &str,
    index: &IndexInfo,
) -> String {
    let mut statline = String::new();
    if let Some(commit) = &index.last_indexed_commit {
        let _ = write!(
            statline,
            "surface {}",
            escape(aos_core::text::truncate_chars(commit, 12))
        );
    }
    if let Some(at) = index.indexed_at {
        if !statline.is_empty() {
            statline.push_str(" · ");
        }
        let _ = write!(statline, "indexed at unix {at}");
    }
    if !index.state.is_empty() && index.state != "fresh" {
        if !statline.is_empty() {
            statline.push_str(" · ");
        }
        let _ = write!(statline, "index state: {}", escape(&index.state));
    }
    if !statline.is_empty() {
        statline.push_str(" · ");
    }
    let _ = write!(statline, "aos-registry {}", env!("CARGO_PKG_VERSION"));

    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{page_title}</title>\n</head>\n<body>\n\
         {masthead}\n\
         <main>\n{body}\n</main>\n\
         <footer class=\"statline\">{statline}</footer>\n</body>\n</html>\n",
        page_title = chrome.page_title(title),
        masthead = masthead(&chrome.brand, "", crumbs, &chrome.session_span()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_covers_html_metacharacters() {
        assert_eq!(
            escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn human_size_picks_units() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn key_fingerprint_matches_native() {
        // sha256("") = 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU (no pad).
        assert_eq!(
            key_fingerprint(""),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn brand_and_session_chrome_render() {
        // Anonymous pages retain a home-linked identity and a neutral title.
        let anon = PageChrome::default();
        assert!(masthead("", "", &[], &anon.session_span()).contains(">AOS Hub</a>"));
        assert_eq!(anon.page_title("log in"), "log in — AOS Hub");
        assert!(anon.session_span().contains("log in"));
        // Branded + signed in: home-linked brand, branded title, email + logout.
        let signed = PageChrome {
            session_email: Some("a@b.example".into()),
            brand: "Acme <Co>".into(),
        };
        assert!(
            masthead(&signed.brand, "", &[], &signed.session_span())
                .contains("<a class=\"brand\" href=\"/\">Acme &lt;Co&gt;</a>")
        );
        assert_eq!(signed.page_title("log in"), "log in — Acme &lt;Co&gt;");
        assert!(signed.session_span().contains("a@b.example"));
        assert!(
            signed
                .session_span()
                .contains("<a href=\"/-/instance\">settings</a>")
        );
        assert!(signed.session_span().contains("log out"));
    }

    #[test]
    fn hash_value_is_compact_and_retains_the_complete_value() {
        let hash = "sha256:0123456789abcdef";
        let html = hash_value(hash);
        assert!(html.contains(">sha256:01234…</code>"));
        assert!(html.contains(&format!("data-hash-value=\"{hash}\"")));
        assert!(html.contains(&format!("data-copy-value=\"{hash}\"")));
        assert!(html.contains("class=\"hash-copy-icon\""));
        assert!(!html.contains(">copy</button>"));
    }

    #[test]
    fn trust_key_value_emphasizes_the_distinguishing_tail() {
        let key = "cache.andyl.org-1:Ed25519:ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let html = trust_key_value(key);
        assert!(html.contains("…OPQRSTUVWXYZ</code>"));
        assert!(html.contains(&format!("data-copy-value=\"{key}\"")));
        assert!(html.contains("aria-label=\"Copy full trust key\""));
    }

    #[test]
    fn tables_render_inside_bounded_scroll_regions() {
        let html = table(&["very long heading"], &[vec!["value".to_string()]]);
        assert!(html.starts_with("<div class=\"table-scroll\""));
        assert!(html.contains("<th scope=\"col\">very long heading</th>"));
        assert!(html.ends_with("</table></div>\n"));
    }
}
