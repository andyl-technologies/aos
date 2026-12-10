//! First-party static assets served under `/_assets/` — the stylesheet, the
//! progressive-enhancement JS bundle, and the self-hosted fonts.
//!
//! These are embedded at build time and served by the shared router
//! ([`crate::connect`]) so both runtimes expose the public browse assets and
//! the hermetic browser-console JavaScript, WebAssembly, and CSS bundle.
//!
//! Every asset is first-party and same-origin: it loads under the strict
//! `default-src 'self'` CSP with no third-party origin, and there are no font
//! CDNs. Browse-asset URLs are stable and use bounded caching. Browser-console
//! filenames contain the bundle's content identity and use immutable caching.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

/// The single first-party stylesheet (`/_assets/style.css`).
pub const STYLESHEET: &str = include_str!("static_assets/style.css");

/// The progressive-enhancement JS bundle (`/_assets/app.js`): live search and
/// the TOML config editor, each an enhancement over a form/textarea that works
/// without JS.
pub const APP_JS: &str = include_str!("static_assets/app.js");

/// The appearance preference bootstrap, loaded before the stylesheet paints.
pub const THEME_JS: &str = include_str!("static_assets/theme.js");

/// The generated browser-console ES module.
pub const CONSOLE_JS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hub-console.js"));

/// The generated browser-console WebAssembly module.
pub const CONSOLE_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hub-console_bg.wasm"));

/// The browser-console stylesheet.
pub const CONSOLE_CSS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hub-console.css"));

/// Version marker for the handwritten wasm-bindgen bootstrap contract.
const CONSOLE_BOOTSTRAP_VERSION: &[u8] = b"bootstrap-api=object-v1\n";

/// Returns the short content identity used in every console asset filename.
#[must_use]
pub fn asset_version() -> &'static str {
    use sha2::{Digest, Sha256};
    use std::sync::LazyLock;
    static VERSION: LazyLock<String> = LazyLock::new(|| {
        let mut hasher = Sha256::new();
        hasher.update(STYLESHEET.as_bytes());
        hasher.update(APP_JS.as_bytes());
        hasher.update(THEME_JS.as_bytes());
        hasher.update(CONSOLE_JS);
        hasher.update(CONSOLE_WASM);
        hasher.update(CONSOLE_CSS);
        hasher.update(CONSOLE_BOOTSTRAP_VERSION);
        hex::encode(hasher.finalize())[..8].to_string()
    });
    VERSION.as_str()
}

/// Returns the content-addressed console JavaScript filename.
#[must_use]
pub fn console_js_name() -> String {
    format!("hub-console-{}.js", asset_version())
}

/// Returns the content-addressed console WebAssembly filename.
#[must_use]
pub fn console_wasm_name() -> String {
    format!("hub-console-{}_bg.wasm", asset_version())
}

/// Returns the content-addressed console stylesheet filename.
#[must_use]
pub fn console_css_name() -> String {
    format!("hub-console-{}.css", asset_version())
}

/// Returns the content-addressed console bootstrap filename.
#[must_use]
pub fn console_bootstrap_name() -> String {
    format!("hub-console-bootstrap-{}.js", asset_version())
}

/// Geist Sans variable (OFL), self-hosted for prose and interface text.
pub const FONT_SANS: &[u8] = include_bytes!("static_assets/Geist-Variable.woff2");

/// Geist Mono variable (OFL), self-hosted for code and machine identifiers.
pub const FONT_MONO: &[u8] = include_bytes!("static_assets/GeistMono-Variable.woff2");

/// The SIL Open Font License text for the embedded fonts.
pub const FONT_LICENSE: &str = include_str!("static_assets/OFL.txt");

/// Serve the stylesheet (`text/css; charset=utf-8`, 1-hour cache).
pub async fn stylesheet() -> Response {
    let response = (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        STYLESHEET,
    )
        .into_response();
    observed_asset(response, STYLESHEET.as_bytes(), "embedded_static_asset")
}

/// Serve the JS bundle (`text/javascript; charset=utf-8`, 1-hour cache).
pub async fn app_js() -> Response {
    let response = (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        APP_JS,
    )
        .into_response();
    observed_asset(response, APP_JS.as_bytes(), "embedded_static_asset")
}

/// Serves the appearance preference bootstrap with a one-hour cache.
pub async fn theme_js() -> Response {
    let response = (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        THEME_JS,
    )
        .into_response();
    observed_asset(response, THEME_JS.as_bytes(), "embedded_static_asset")
}

/// Serves one exact content-addressed browser-console asset.
///
/// Unknown and stable legacy filenames return `404`; this keeps the immutable
/// cache contract honest across both native and Worker deployments.
pub async fn console_asset(Path(asset): Path<String>) -> Response {
    if asset == console_js_name() {
        return immutable_asset("text/javascript; charset=utf-8", CONSOLE_JS);
    }
    if asset == console_wasm_name() {
        return immutable_asset("application/wasm", CONSOLE_WASM);
    }
    if asset == console_css_name() {
        return immutable_asset("text/css; charset=utf-8", CONSOLE_CSS);
    }
    if asset == console_bootstrap_name() {
        let source = format!(
            "import init, {{ mount }} from './{}';\n\nawait init({{ module_or_path: new URL('./{}', import.meta.url) }});\nmount();\n",
            console_js_name(),
            console_wasm_name(),
        );
        let evidence = aos_hub_db::application_body_observation::produced_evidence(
            source.as_bytes(),
            "console_bootstrap",
            include_bytes!("assets.rs"),
            "exact_installed_console_asset_names_and_bytes",
        );
        let mut response = (
            [
                (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            source,
        )
            .into_response();
        if let Some(evidence) = evidence {
            response.extensions_mut().insert(evidence);
        }
        return response;
    }
    observed_asset(
        StatusCode::NOT_FOUND.into_response(),
        b"",
        "unknown_console_asset_empty_reply",
    )
}

fn immutable_asset(content_type: &'static str, bytes: &'static [u8]) -> Response {
    let response = (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        bytes,
    )
        .into_response();
    observed_asset(response, bytes, "embedded_static_asset")
}

/// Serves the variable sans-serif font.
pub async fn font_sans() -> Response {
    font_response(FONT_SANS)
}

/// Serves the variable monospace font.
pub async fn font_mono() -> Response {
    font_response(FONT_MONO)
}

/// Serve the font license text.
pub async fn font_license() -> Response {
    let response = (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        FONT_LICENSE,
    )
        .into_response();
    observed_asset(response, FONT_LICENSE.as_bytes(), "embedded_static_asset")
}

/// Build a `woff2` font response with a one-day cache (stable, non-hashed URLs,
/// so not `immutable` — a hub upgrade that reships fonts must take effect).
fn font_response(bytes: &'static [u8]) -> Response {
    let response = (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
        .into_response();
    observed_asset(response, bytes, "embedded_static_asset")
}

fn observed_asset(mut response: Response, bytes: &[u8], constructor: &'static str) -> Response {
    aos_hub_db::application_body_observation::produced(
        &mut response,
        bytes,
        constructor,
        include_bytes!("assets.rs"),
        "exact_installed_console_asset_names_and_bytes",
    );
    response
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod body_observation_tests {
    use aos_hub_db::application_body_observation::{BodyEvidence, image, observe};
    use axum::body::to_bytes;

    #[tokio::test]
    async fn actual_static_asset_constructor_matches_actual_offered_bytes() {
        let response = observe(crate::web::assets::stylesheet()).await;
        let evidence = response.extensions().get::<BodyEvidence>().unwrap().clone();
        let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
        assert_eq!(evidence.constructor, "embedded_static_asset");
        assert_eq!(evidence.reply.byte_size, bytes.len().to_string());
        assert_eq!(evidence.reply.sha256, image(&bytes).sha256);
        assert_eq!(&bytes[..], crate::web::assets::STYLESHEET.as_bytes());
        assert!(evidence.request.is_none());
    }
}
