//! First-party static assets served under `/_assets/` — the stylesheet, the
//! progressive-enhancement JS bundle, and the self-hosted fonts.
//!
//! When the `embedded-assets` feature is enabled (native standalone builds and
//! local workerd e2e fixtures), the bytes are stored in `static` slices and
//! served directly by the shared router ([`crate::connect`]). When disabled
//! (production Cloudflare Workers), Cloudflare's `[assets]` edge binding serves
//! `$out/assets/_assets/` before invoking the Worker, so the Worker WASM carries
//! only the compile-time content-version string (`AOS_HUB_ASSET_VERSION`) and
//! zero embedded asset bytes.
//!
//! Every asset is first-party and same-origin: it loads under the strict
//! `default-src 'self'` CSP with no third-party origin, and there are no font
//! CDNs. Browse-asset URLs are stable and use bounded caching. Browser-console
//! filenames contain the bundle's content identity and use immutable caching.

use axum::extract::Path;
#[cfg(feature = "embedded-assets")]
use axum::http::header;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

/// The single first-party stylesheet (`/_assets/style.css`).
#[cfg(feature = "embedded-assets")]
pub static STYLESHEET: &str = include_str!("static_assets/style.css");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static STYLESHEET: &str = "";

/// The progressive-enhancement JS bundle (`/_assets/app.js`): live search and
/// the TOML config editor, each an enhancement over a form/textarea that works
/// without JS.
#[cfg(feature = "embedded-assets")]
pub static APP_JS: &str = include_str!("static_assets/app.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static APP_JS: &str = "";

/// Interactive typed config composer and ability effect stub builder
/// (`/_assets/ref-composer.js`).
#[cfg(feature = "embedded-assets")]
pub static REF_COMPOSER_JS: &str = include_str!("static_assets/ref-composer.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static REF_COMPOSER_JS: &str = "";

/// "My System" composition tray and local snapshot catalog overlay
/// (`/_assets/ref-tray.js`).
#[cfg(feature = "embedded-assets")]
pub static REF_TRAY_JS: &str = include_str!("static_assets/ref-tray.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static REF_TRAY_JS: &str = "";

/// Zero-upload local host snapshot inspector (`/_assets/ref-snapshot.js`).
#[cfg(feature = "embedded-assets")]
pub static REF_SNAPSHOT_JS: &str = include_str!("static_assets/ref-snapshot.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static REF_SNAPSHOT_JS: &str = "";

/// The appearance preference bootstrap, loaded before the stylesheet paints.
#[cfg(feature = "embedded-assets")]
pub static THEME_JS: &str = include_str!("static_assets/theme.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static THEME_JS: &str = "";

/// Styles for the shared page shell and management pages (`/_assets/hub.css`).
#[cfg(feature = "embedded-assets")]
pub static HUB_CSS: &str = include_str!("static_assets/hub.css");

/// Progressive enhancement for forms, search, and live status
/// (`/_assets/hub.js`). Every page works without it.
#[cfg(feature = "embedded-assets")]
pub static HUB_JS: &str = include_str!("static_assets/hub.js");

/// Drives passkey sign-in and enrollment (`/_assets/passkey.js`), which browsers
/// only offer to scripts.
#[cfg(feature = "embedded-assets")]
pub static PASSKEY_JS: &str = include_str!("static_assets/passkey.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static PASSKEY_JS: &str = "";

/// The script that drives upload panels (`/_assets/upload.js`).
#[cfg(feature = "embedded-assets")]
pub static UPLOAD_JS: &str = include_str!("static_assets/upload.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static UPLOAD_JS: &str = "";

/// The cache workflow of upload panels (`/_assets/upload-cache.js`).
#[cfg(feature = "embedded-assets")]
pub static UPLOAD_CACHE_JS: &str = include_str!("static_assets/upload-cache.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static UPLOAD_CACHE_JS: &str = "";

/// The registry workflow of upload panels (`/_assets/upload-registry.js`).
#[cfg(feature = "embedded-assets")]
pub static UPLOAD_REGISTRY_JS: &str = include_str!("static_assets/upload-registry.js");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static UPLOAD_REGISTRY_JS: &str = "";

/// The styles of upload panels (`/_assets/upload.css`).
#[cfg(feature = "embedded-assets")]
pub static UPLOAD_CSS: &str = include_str!("static_assets/upload.css");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static UPLOAD_CSS: &str = "";

/// The generated JavaScript interface of the upload engine.
#[cfg(feature = "embedded-assets")]
static UPLOAD_ENGINE_JS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hub-upload.js"));

/// The upload engine's WebAssembly module, stored compressed.
#[cfg(feature = "embedded-assets")]
static UPLOAD_ENGINE_WASM_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/hub-upload_bg.wasm.gz"));

/// Whether this build contains the browser upload engine.
///
/// Development builds without WebAssembly tools leave it out. Their upload
/// panels then show the equivalent command instead.
pub const UPLOAD_ENGINE_PRESENT: bool =
    matches!(env!("AOS_HUB_UPLOAD_ENGINE").as_bytes(), b"present");

/// Compile-time 8-character content identity shared by every content-addressed asset filename.
static ASSET_VERSION: &str = env!("AOS_HUB_ASSET_VERSION");

/// Returns the short content identity shared by every content-addressed asset filename.
#[must_use]
pub fn asset_version() -> &'static str {
    ASSET_VERSION
}

/// Returns the content-addressed filename of the upload engine's interface.
#[must_use]
pub fn upload_engine_js_name() -> String {
    format!("hub-upload-{}.js", asset_version())
}

/// Returns the content-addressed filename of the upload engine's module.
#[must_use]
pub fn upload_engine_wasm_name() -> String {
    format!("hub-upload-{}_bg.wasm", asset_version())
}

/// Geist Sans variable (OFL), self-hosted for prose and interface text.
#[cfg(feature = "embedded-assets")]
pub static FONT_SANS: &[u8] = include_bytes!("static_assets/Geist-Variable.woff2");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static FONT_SANS: &[u8] = &[];

/// Geist Mono variable (OFL), self-hosted for code and machine identifiers.
#[cfg(feature = "embedded-assets")]
pub static FONT_MONO: &[u8] = include_bytes!("static_assets/GeistMono-Variable.woff2");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static FONT_MONO: &[u8] = &[];

/// The SIL Open Font License text for the embedded fonts.
#[cfg(feature = "embedded-assets")]
pub static FONT_LICENSE: &str = include_str!("static_assets/OFL.txt");
/// Empty placeholder when static assets are served by the edge `[assets]` binding.
#[cfg(not(feature = "embedded-assets"))]
pub static FONT_LICENSE: &str = "";

/// Serve the stylesheet (`text/css; charset=utf-8`, 1-hour cache).
pub async fn stylesheet() -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        STYLESHEET,
    )
        .into_response()
}

/// Serve the JS bundle (`text/javascript; charset=utf-8`, 1-hour cache).
pub async fn app_js() -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        APP_JS,
    )
        .into_response()
}

/// Serves the page shell and management stylesheet with a one-hour cache.
pub async fn hub_css() -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        HUB_CSS,
    )
        .into_response()
}

/// Serves the management enhancement script with a one-hour cache.
pub async fn hub_js() -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        HUB_JS,
    )
        .into_response()
}

/// Serves the passkey script with a one-hour cache.
pub async fn passkey_js() -> Response {
    page_script(PASSKEY_JS)
}

/// Serves the interactive typed config composer script with a one-hour cache.
pub async fn ref_composer_js() -> Response {
    page_script(REF_COMPOSER_JS)
}

/// Serves the "My System" composition tray and overlay script with a one-hour cache.
pub async fn ref_tray_js() -> Response {
    page_script(REF_TRAY_JS)
}

/// Serves the zero-upload local host snapshot script with a one-hour cache.
pub async fn ref_snapshot_js() -> Response {
    page_script(REF_SNAPSHOT_JS)
}

/// Serves the upload panel script with a one-hour cache.
pub async fn upload_js() -> Response {
    page_script(UPLOAD_JS)
}

/// Serves the cache workflow of upload panels with a one-hour cache.
pub async fn upload_cache_js() -> Response {
    page_script(UPLOAD_CACHE_JS)
}

/// Serves the registry workflow of upload panels with a one-hour cache.
pub async fn upload_registry_js() -> Response {
    page_script(UPLOAD_REGISTRY_JS)
}

#[cfg(not(feature = "embedded-assets"))]
fn page_script(_source: &'static str) -> Response {
    // The edge serves these files itself, so the placeholder is never useful.
    StatusCode::NOT_FOUND.into_response()
}

#[cfg(feature = "embedded-assets")]
fn page_script(source: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        source,
    )
        .into_response()
}

/// Serves the upload panel styles with a one-hour cache.
pub async fn upload_css() -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        UPLOAD_CSS,
    )
        .into_response()
}

/// Serves the appearance preference bootstrap with a one-hour cache.
pub async fn theme_js() -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        THEME_JS,
    )
        .into_response()
}

/// Serves one exact content-addressed asset.
///
/// Unknown and stable legacy filenames return `404`; this keeps the immutable
/// cache contract honest across both native and Worker deployments.
pub async fn versioned_asset(headers: HeaderMap, Path(asset): Path<String>) -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    {
        let _ = (headers, asset);
        return StatusCode::NOT_FOUND.into_response();
    }

    #[cfg(feature = "embedded-assets")]
    {
        if UPLOAD_ENGINE_PRESENT && asset == upload_engine_js_name() {
            return immutable_asset("text/javascript; charset=utf-8", UPLOAD_ENGINE_JS);
        }
        if UPLOAD_ENGINE_PRESENT && asset == upload_engine_wasm_name() {
            return upload_engine_response(&headers);
        }
        StatusCode::NOT_FOUND.into_response()
    }
}

#[cfg(feature = "embedded-assets")]
fn decompress(compressed: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(compressed).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(feature = "embedded-assets")]
fn upload_engine_response(headers: &HeaderMap) -> Response {
    // On wasm32 Workers, `worker::Response` leaves `encodeBody` at its default
    // `"automatic"`, so returning pre-gzipped bytes with `Content-Encoding:
    // gzip` causes workerd to compress the payload a second time. Return raw
    // WebAssembly bytes on wasm32 and let the edge runtime negotiate encoding.
    if !cfg!(target_arch = "wasm32") && accepts_gzip(headers) {
        let mut response = immutable_asset("application/wasm", UPLOAD_ENGINE_WASM_GZ);
        response.headers_mut().insert(
            header::CONTENT_ENCODING,
            header::HeaderValue::from_static("gzip"),
        );
        response.headers_mut().insert(
            header::VARY,
            header::HeaderValue::from_static("Accept-Encoding"),
        );
        return response;
    }
    match decompress(UPLOAD_ENGINE_WASM_GZ) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/wasm"),
                (header::VARY, "Accept-Encoding"),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            bytes,
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "failed to decompress the embedded upload engine");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(feature = "embedded-assets")]
fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .any(|value| {
            value.to_str().ok().is_some_and(|raw| {
                raw.split(',').any(|entry| {
                    let mut parts = entry.split(';');
                    let coding = parts.next().map_or("", str::trim);
                    if !coding.eq_ignore_ascii_case("gzip")
                        && !coding.eq_ignore_ascii_case("x-gzip")
                    {
                        return false;
                    }
                    // Respect explicit rejection (`q=0`, `q=0.0`, `q=0.000`).
                    for param in parts {
                        if let Some((key, val)) = param.split_once('=')
                            && key.trim().eq_ignore_ascii_case("q")
                        {
                            let q = val.trim();
                            if q == "0"
                                || q.strip_prefix("0.").is_some_and(|frac| {
                                    !frac.is_empty() && frac.bytes().all(|b| b == b'0')
                                })
                            {
                                return false;
                            }
                        }
                    }
                    true
                })
            })
        })
}

#[cfg(feature = "embedded-assets")]
fn immutable_asset(content_type: &'static str, bytes: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        bytes,
    )
        .into_response()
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
    #[cfg(not(feature = "embedded-assets"))]
    return StatusCode::NOT_FOUND.into_response();

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        FONT_LICENSE,
    )
        .into_response()
}

/// Build a `woff2` font response with a one-day cache (stable, non-hashed URLs,
/// so not `immutable` — a hub upgrade that reships fonts must take effect).
fn font_response(bytes: &'static [u8]) -> Response {
    #[cfg(not(feature = "embedded-assets"))]
    {
        let _ = bytes;
        return StatusCode::NOT_FOUND.into_response();
    }

    #[cfg(feature = "embedded-assets")]
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
        .into_response()
}

#[cfg(all(test, feature = "embedded-assets"))]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn compile_time_asset_version_matches_sha256_contract() {
        let mut hasher = Sha256::new();
        hasher.update(STYLESHEET.as_bytes());
        hasher.update(APP_JS.as_bytes());
        hasher.update(REF_COMPOSER_JS.as_bytes());
        hasher.update(REF_TRAY_JS.as_bytes());
        hasher.update(REF_SNAPSHOT_JS.as_bytes());
        hasher.update(THEME_JS.as_bytes());
        hasher.update(HUB_CSS.as_bytes());
        hasher.update(HUB_JS.as_bytes());
        hasher.update(PASSKEY_JS.as_bytes());
        hasher.update(UPLOAD_JS.as_bytes());
        hasher.update(UPLOAD_CACHE_JS.as_bytes());
        hasher.update(UPLOAD_REGISTRY_JS.as_bytes());
        hasher.update(UPLOAD_CSS.as_bytes());
        hasher.update(UPLOAD_ENGINE_JS);
        hasher.update(decompress(UPLOAD_ENGINE_WASM_GZ).unwrap());
        let expected = &hex::encode(hasher.finalize())[..8];
        assert_eq!(asset_version(), expected);
    }

    #[tokio::test]
    async fn the_upload_engine_is_served_only_when_this_build_contains_it() {
        let expected = if UPLOAD_ENGINE_PRESENT {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        for name in [upload_engine_js_name(), upload_engine_wasm_name()] {
            let response = versioned_asset(HeaderMap::new(), Path(name)).await;
            assert_eq!(response.status(), expected);
        }

        let stale = versioned_asset(HeaderMap::new(), Path("hub-upload-0.js".into())).await;
        assert_eq!(stale.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn ref_composer_js_asset_is_served_with_strict_csp_invariants() {
        let response = ref_composer_js().await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap(),
            "nosniff"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.contains("ref-page-data"));
        assert!(body.contains("data-ref-composer-slot"));
        assert!(body.contains("apm credential encrypt "));
        assert!(!body.contains("eval("));
        assert!(!body.contains("new Function"));
        assert!(!body.contains(".innerHTML"));
    }

    #[tokio::test]
    async fn ref_tray_and_snapshot_js_assets_are_served_with_strict_csp_invariants() {
        for (response, expected_marker) in [
            (ref_tray_js().await, "aos-hub:system-tray:v1:"),
            (ref_snapshot_js().await, "aos-hub:snapshot-overlay:v1"),
        ] {
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/javascript; charset=utf-8"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(body.contains(expected_marker));
            assert!(!body.contains("eval("));
            assert!(!body.contains("new Function"));
            assert!(!body.contains(".innerHTML"));
        }
    }

    #[test]
    fn accepts_gzip_respects_q_values_and_multiple_codings() {
        let mut headers = HeaderMap::new();
        assert!(!accepts_gzip(&headers));

        headers.insert(
            header::ACCEPT_ENCODING,
            "br, gzip, deflate".parse().unwrap(),
        );
        assert!(accepts_gzip(&headers));

        headers.insert(header::ACCEPT_ENCODING, "gzip;q=0, br".parse().unwrap());
        assert!(!accepts_gzip(&headers));

        headers.insert(header::ACCEPT_ENCODING, "gzip;q=0.5".parse().unwrap());
        assert!(accepts_gzip(&headers));
    }
}
