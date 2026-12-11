//! First-party no-JS HTML page rendering for the registry web surface.

use super::snapshot::{MergedPackage, sorted_versions};
use super::spa::SpaAssets;

/// Self-contained, first-party page chrome shared by every generated page.
///
/// The release-engineering-paper aesthetic loosely: a monospace body,
/// hairline rules, and plain tables — no external stylesheet, script, or
/// font.
const PAGE_STYLE: &str = "\
:root{color-scheme:light dark}\
body{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;\
max-width:60rem;margin:2rem auto;padding:0 1rem;line-height:1.5}\
h1,h2{font-weight:600;border-bottom:1px solid currentColor;padding-bottom:.25rem}\
table{border-collapse:collapse;width:100%;margin:1rem 0}\
th,td{text-align:left;padding:.3rem .6rem;border-bottom:1px solid #8884}\
th{font-weight:600}\
code{white-space:pre-wrap;word-break:break-all}\
a{color:inherit}\
.note{font-size:.85rem;opacity:.8;margin-top:2rem;border-top:1px solid #8884;padding-top:.5rem}";

/// Render the content-bearing `index.html` home page.
pub(super) fn render_index_html(
    name: &str,
    description: Option<&str>,
    packages: &[MergedPackage],
    spa: Option<&SpaAssets>,
) -> String {
    let mut body = String::new();
    body.push_str(&format!("<h1>{}</h1>\n", escape(name)));
    if let Some(description) = description {
        body.push_str(&format!("<p>{}</p>\n", escape(description)));
    }

    body.push_str(&format!("<h2>Packages ({})</h2>\n", packages.len()));
    if packages.is_empty() {
        body.push_str("<p>No packages published yet.</p>\n");
    } else {
        body.push_str(
            "<table>\n<tr><th>Package</th><th>Version</th><th>License</th>\
             <th>Description</th></tr>\n",
        );
        for pkg in packages {
            body.push_str(&format!(
                "<tr><td><a href=\"browse/{name}.html\">{name}</a></td>\
                 <td>{version}</td><td>{license}</td><td>{description}</td></tr>\n",
                name = escape(&pkg.newest.name),
                version = escape(&pkg.newest.version),
                license = escape(&pkg.newest.license),
                description = escape(&pkg.newest.description),
            ));
        }
        body.push_str("</table>\n");
    }

    body.push_str(
        "<p class=\"note\">This registry is verified client-side: \
         signatures are checked against the committed roster, never trusted \
         from this page. This static page is the no-JS floor; when the web \
         app is present it progressively enhances this same URL.</p>\n",
    );

    page(&format!("{name} — registry"), &body, spa)
}

/// Render the per-package `browse/<name>.html` static page.
pub(super) fn render_browse_html(
    registry_name: &str,
    pkg: &MergedPackage,
    spa: Option<&SpaAssets>,
) -> String {
    let name = &pkg.newest.name;
    let mut body = String::new();
    body.push_str(&format!(
        "<p><a href=\"../index.html\">&larr; {}</a></p>\n",
        escape(registry_name)
    ));
    body.push_str(&format!("<h1>{}</h1>\n", escape(name)));
    body.push_str(&format!("<p>{}</p>\n", escape(&pkg.newest.description)));

    body.push_str("<table>\n");
    if let Some(homepage) = &pkg.newest.homepage {
        // Homepage is a package-declared URL, not a page asset. Only http(s)
        // homepages become links; anything else (`javascript:`, `data:`, …)
        // renders as escaped text, since HTML-attribute escaping does not
        // neutralize a dangerous URL scheme.
        let cell = if homepage.starts_with("http://") || homepage.starts_with("https://") {
            format!("<a href=\"{href}\">{href}</a>", href = escape(homepage))
        } else {
            escape(homepage)
        };
        body.push_str(&format!("<tr><th>Homepage</th><td>{cell}</td></tr>\n"));
    }
    body.push_str(&format!(
        "<tr><th>License</th><td>{}</td></tr>\n",
        escape(&pkg.newest.license)
    ));
    body.push_str(&format!(
        "<tr><th>Maintainer</th><td>{}</td></tr>\n",
        escape(&pkg.newest.maintainer)
    ));
    body.push_str("</table>\n");

    body.push_str("<h2>Versions</h2>\n");
    body.push_str(
        "<table>\n<tr><th>Version</th><th>Platform</th><th>NAR size</th>\
         <th>Closure size</th><th>Store path</th><th>narinfo</th></tr>\n",
    );
    for (version, platforms) in sorted_versions(pkg) {
        for meta in platforms.values() {
            let hash = store_path_hash(&meta.store_path);
            body.push_str(&format!(
                "<tr><td>{version}</td><td>{platform}</td><td>{nar_size}</td>\
                 <td>{closure_size}</td><td><code>{store_path}</code></td>\
                 <td><a href=\"/{hash}.narinfo\">{hash}.narinfo</a></td></tr>\n",
                version = escape(version),
                platform = escape(&meta.platform),
                nar_size = meta.nar_size,
                closure_size = meta.closure_size,
                store_path = escape(&meta.store_path),
                hash = escape(hash),
            ));
        }
    }
    body.push_str("</table>\n");

    body.push_str(
        "<p class=\"note\">narinfo links resolve against this registry's \
         Nix binary cache surface on the same origin.</p>\n",
    );

    page(&format!("{name} — {registry_name}"), &body, spa)
}

/// Wrap rendered `body` HTML in the shared, first-party page shell.
///
/// When `spa` is present, the page's `<head>` additionally carries the
/// SPA's stylesheet `<link>` and a `<script type="module">` loader that
/// boots the WASM app from same-origin `web/` assets. The body content is
/// emitted unconditionally — the SPA mounts over the no-JS floor, never
/// replaces it as the served bytes — so curl, lynx, and a scripting-blocked
/// browser still see real content.
fn page(title: &str, body: &str, spa: Option<&SpaAssets>) -> String {
    let head_extra = spa.map(SpaAssets::head_markup).unwrap_or_default();
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{PAGE_STYLE}</style>\n{head_extra}</head>\n<body>\n{body}</body>\n</html>\n",
        title = escape(title),
    )
}

/// Extract the hash component from a store path for narinfo permalinks.
fn store_path_hash(store_path: &str) -> &str {
    aos_registry_client::registry::parse::store_path_hash(store_path)
}

/// HTML-escape dynamic text so package-controlled strings cannot inject
/// markup into a generated page.
fn escape(text: &str) -> String {
    aos_core::text::escape_html(text)
}
