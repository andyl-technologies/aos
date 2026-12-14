//! Static web-surface generation for a registry's own CDN bucket.
//!
//! Producer-side tooling that turns the committed registry tree
//! (`registry.toml` plus `packages/<x>/<name>.toml`) into the static, no-JS
//! registry *`web` surface*: a set of content-bearing HTML pages and JSON
//! snapshots a registry serves directly from its own object store, with **zero
//! hub in the serving path**. The artifacts produced here are the *no-JS tier*:
//! real, content-bearing pages that the Leptos-CSR WASM SPA
//! (`aos-registry-web`) progressively enhances when it is dropped in alongside
//! — the floor is always the deliverable.
//!
//! This surface is deliberately a distribution listing. Its snapshots contain
//! registry package and artifact coordinates only; they do not claim to be a
//! package option or method schema. Schema-aware clients use the checked
//! signed `runtime::RuntimeDocument` served by APM, Hub, or the language
//! server.
//!
//! When [`WebConfig::spa_dist`] points at a built SPA dist (the output of
//! `trunk build --release` in `crates/registry/aos-registry-web`), the generator
//! also stages that dist's hash-named `web/app-<hash>_bg.wasm`,
//! `web/app-<hash>.js`, and `web/style-<hash>.css`, and injects a
//! same-origin `<script type="module">` loader plus stylesheet `<link>`
//! into every generated page so the CSR SPA mounts over the no-JS floor.
//! The SPA is built separately (Rust→wasm via `trunk`, not by this native
//! crate's build, to avoid a build-graph cycle); `apr web generate
//! --spa-dist <dir>` then ships it. The page bytes stay content-bearing
//! either way — curl and lynx always see real content.
//!
//! [`generate_web_surface`] writes the following layout under the output
//! directory, mirroring the upload classes in
//! [`crate::registry::static_upload`] (everything here is *mutable* — none
//! of it is hash-named yet):
//!
//! ```text
//! index.html                 registry home — packages table, channels,
//!                            trust note (self-contained inline CSS)
//! web/config.json            branding defaults (name, accent?, hub_url?)
//! web/index.json             registry meta + package summary snapshot
//! web/packages/<name>.json   per-package versions × platforms snapshot
//! browse/<name>.html         per-package static page (no-JS)
//! ```
//!
//! The JSON snapshots are stable data contracts the SPA reads. `index.json`
//! is shaped:
//!
//! ```json
//! {
//!   "name": "aos-core",
//!   "description": "The core AOS registry",
//!   "generator": "apr web generate",
//!   "generated_at": "2026-06-13T00:00:00Z",
//!   "packages": [
//!     { "name": "curl", "latest_version": "8.5.0",
//!       "description": "URL transfers", "license": "MIT" }
//!   ]
//! }
//! ```
//!
//! and `web/packages/<name>.json`:
//!
//! ```json
//! {
//!   "name": "curl",
//!   "description": "URL transfers",
//!   "homepage": "https://curl.se",
//!   "license": "MIT",
//!   "maintainer": "aos-team",
//!   "versions": [
//!     { "version": "8.5.0", "platforms": [
//!       { "platform": "x86_64-linux",
//!         "store_path": "/var/lib/store/h7j..-curl-8.5.0",
//!         "nar_hash": "sha256:..", "nar_size": 3145728,
//!         "closure_size": 52428800 }
//!     ] }
//!   ]
//! }
//! ```
//!
//! Every page is strictly first-party: inline CSS, no external stylesheet,
//! script, font, or analytics URL. All dynamic text is HTML-escaped so a
//! hostile package description cannot inject markup. `config.json`'s `hub_url`,
//! when set, is the *only* place an absolute off-origin URL is recorded, and it
//! is data the SPA reads — never an asset reference baked into a page.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

mod html;
mod snapshot;
mod spa;
mod upload;

pub use upload::{upload_web_surface, upload_web_surface_to_all};

use html::{render_browse_html, render_index_html};
use snapshot::{
    ConfigSnapshot, GENERATOR, IndexPackage, IndexSnapshot, collect_packages, iso8601_now,
    package_snapshot, read_registry_meta,
};
use spa::stage_spa_dist;

/// Branding and wiring defaults for a generated web surface.
///
/// These values flow into `web/config.json` (consumed by the SPA at
/// runtime) and into the page chrome of the static HTML. They are unsigned,
/// origin-only content and never change what `apm` or Nix accept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebConfig {
    /// Display name for the registry, shown in page titles and headers.
    ///
    /// Defaults to the registry's `registry.toml` name when left empty by
    /// the caller; [`generate_web_surface`] fills it in.
    pub name: String,
    /// Optional accent color (any CSS color token) for the SPA theme.
    ///
    /// Recorded in `config.json` only; the no-JS pages use a neutral
    /// first-party palette regardless.
    pub accent: Option<String>,
    /// Optional hub base URL the SPA connects to for dynamic features
    /// (search, auth, publish status). Absent means a fully standalone,
    /// same-origin-only surface.
    pub hub_url: Option<String>,
    /// Optional path to a built SPA dist directory (the output of
    /// `trunk build --release` in `crates/registry/aos-registry-web`).
    ///
    /// When set, [`generate_web_surface`] copies the dist's hash-named
    /// `*_bg.wasm`, `*.js`, and `*.css` into `web/` (normalized to the
    /// web-surface names `app-<hash>_bg.wasm`, `app-<hash>.js`,
    /// `style-<hash>.css`) and injects a same-origin `<script
    /// type="module">` loader and stylesheet `<link>` into every generated
    /// page, so the CSR SPA progressively enhances the no-JS floor. Absent,
    /// only the no-JS tier is emitted.
    pub spa_dist: Option<PathBuf>,
}

/// Generate the static no-JS web surface for a committed registry.
///
/// Reads `registry_dir`'s `registry.toml` for branding fallbacks and walks
/// `packages/` (via [`aos_registry_client::registry::parse::parse_registry`]
/// over each snapshot platform) to
/// collect every published version and platform, then writes `index.html`,
/// `web/config.json`, `web/index.json`, one `web/packages/<name>.json` per
/// package, and one `browse/<name>.html` per package into `output_dir`.
///
/// `config` supplies branding defaults; an empty [`WebConfig::name`] is
/// filled from `registry.toml`. The returned vector lists every file
/// written, in a deterministic order (`index.html`, the two top-level JSON
/// docs, then per-package JSON and HTML sorted by package name), so callers
/// can upload exactly the generated set.
///
/// Channels are summarized only when the git surface makes them trivially
/// available; this generator runs over the committed working tree without
/// surface access, so `index.json` omits channels — they are added when the
/// hub (or a surface-aware caller) regenerates the snapshot.
///
/// # Errors
///
/// Returns an error if `registry.toml` or a package TOML file cannot be read
/// or parsed, or if any output file or directory cannot be written.
pub fn generate_web_surface(
    registry_dir: &Path,
    output_dir: &Path,
    config: WebConfig,
) -> Result<Vec<PathBuf>> {
    let (registry_name, registry_description) = read_registry_meta(registry_dir)?;
    let packages = collect_packages(registry_dir)?;

    let mut config = config;
    if config.name.is_empty() {
        config.name = registry_name.clone();
    }

    std::fs::create_dir_all(output_dir)
        .with_context(|| format!("creating {}", output_dir.display()))?;
    std::fs::create_dir_all(output_dir.join("web").join("packages")).with_context(|| {
        format!(
            "creating {}",
            output_dir.join("web").join("packages").display()
        )
    })?;
    std::fs::create_dir_all(output_dir.join("browse"))
        .with_context(|| format!("creating {}", output_dir.join("browse").display()))?;

    let mut written = Vec::new();

    // Stage the Leptos CSR SPA dist (if provided) into web/ and resolve the
    // same-origin asset names the page loaders reference. Absent, every
    // page stays the strictly first-party no-JS floor.
    let spa = match &config.spa_dist {
        Some(dist) => Some(stage_spa_dist(dist, output_dir, &mut written)?),
        None => None,
    };

    // index.html — the content-bearing no-JS home page, progressively
    // enhanced by the SPA loader when `spa` is present.
    let index_html = render_index_html(
        &config.name,
        registry_description.as_deref(),
        &packages,
        spa.as_ref(),
    );
    written.push(write_file(output_dir, "index.html", &index_html)?);

    // web/config.json — branding defaults.
    let config_json = to_json_pretty(&ConfigSnapshot {
        name: config.name.clone(),
        accent: config.accent.clone(),
        hub_url: config.hub_url.clone(),
    })?;
    written.push(write_file(output_dir, "web/config.json", &config_json)?);

    // web/index.json — registry snapshot.
    let index_snapshot = IndexSnapshot {
        name: config.name.clone(),
        description: registry_description.clone().unwrap_or_default(),
        generator: GENERATOR,
        generated_at: iso8601_now(),
        packages: packages
            .iter()
            .map(|pkg| IndexPackage {
                name: pkg.newest.name.clone(),
                latest_version: pkg.newest.version.clone(),
                description: pkg.newest.description.clone(),
                license: pkg.newest.license.clone(),
            })
            .collect(),
    };
    written.push(write_file(
        output_dir,
        "web/index.json",
        &to_json_pretty(&index_snapshot)?,
    )?);

    // Per-package JSON snapshots and static browse pages.
    for pkg in &packages {
        let snapshot = package_snapshot(pkg);
        let rel = format!("web/packages/{}.json", pkg.newest.name);
        written.push(write_file(output_dir, &rel, &to_json_pretty(&snapshot)?)?);

        let html = render_browse_html(&config.name, pkg, spa.as_ref());
        let rel = format!("browse/{}.html", pkg.newest.name);
        written.push(write_file(output_dir, &rel, &html)?);
    }

    Ok(written)
}

/// Serialize a value to pretty JSON with a trailing newline.
fn to_json_pretty<T: Serialize>(value: &T) -> Result<String> {
    let mut json = serde_json::to_string_pretty(value).context("serializing JSON snapshot")?;
    json.push('\n');
    Ok(json)
}

/// Write `content` to `relative_path` under `output_dir`, returning the
/// absolute path written.
fn write_file(output_dir: &Path, relative_path: &str, content: &str) -> Result<PathBuf> {
    let path = output_dir.join(relative_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    aos_fs::write_atomic(
        &path,
        content.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests;
