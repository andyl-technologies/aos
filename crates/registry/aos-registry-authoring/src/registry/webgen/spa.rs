//! Optional Leptos CSR WASM SPA dist staging and loader markup generation.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The same-origin asset names of a staged SPA dist, referenced by the page
/// loaders.
///
/// All three are first-party files under the registry's own `web/` prefix —
/// never an off-origin URL — so they satisfy the strict asset policy and a
/// `default-src 'self'` CSP (the hub additionally allows
/// `'wasm-unsafe-eval'` on these paths to run the WASM; see
/// `aos_hub_service::compat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SpaAssets {
    /// The `web/app-<hash>.js` wasm-bindgen glue path (relative to root).
    pub js: String,
    /// The `web/app-<hash>_bg.wasm` module path (relative to root).
    pub wasm: String,
    /// The `web/style-<hash>.css` stylesheet path (relative to root).
    pub css: String,
}

impl SpaAssets {
    /// The `<head>` markup that loads the SPA: a same-origin stylesheet link
    /// and an ES-module loader that initializes the WASM and mounts the app.
    ///
    /// The module script is first-party (same-origin `web/`), so it needs no
    /// nonce under `default-src 'self'`; the hub permits `'wasm-unsafe-eval'`
    /// on the web-surface paths so the module's `WebAssembly` instantiation
    /// runs on Chromium.
    pub(super) fn head_markup(&self) -> String {
        format!(
            "<link rel=\"stylesheet\" href=\"/{css}\">\n\
             <script type=\"module\">\n\
             import init from '/{js}';\n\
             init({{ module_or_path: '/{wasm}' }});\n\
             </script>\n",
            css = self.css,
            js = self.js,
            wasm = self.wasm,
        )
    }
}

/// Copy a built SPA dist into `output_dir/web/`, normalizing the filenames
/// to the web-surface artifact shape and returning the same-origin paths the
/// page loaders reference.
///
/// `trunk build --release` emits hash-named `<bin>-<hash>.js`,
/// `<bin>-<hash>_bg.wasm`, and `<name>-<hash>.css` under its `dist/`. This
/// stages exactly those three into `web/app-<hash>.js`,
/// `web/app-<hash>_bg.wasm`, and `web/style-<hash>.css` (hash preserved so
/// they keep their immutable cache class), pushing each onto `written`.
///
/// # Errors
///
/// Returns an error when `dist` is unreadable or does not contain exactly
/// one `_bg.wasm`, one non-snippet `.js`, and one `.css` file.
pub(super) fn stage_spa_dist(
    dist: &Path,
    output_dir: &Path,
    written: &mut Vec<PathBuf>,
) -> Result<SpaAssets> {
    let mut wasm_src = None;
    let mut js_src = None;
    let mut css_src = None;

    for entry in
        std::fs::read_dir(dist).with_context(|| format!("reading SPA dist {}", dist.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with("_bg.wasm") {
            wasm_src = Some((entry.path(), name));
        } else if name.ends_with(".css") {
            css_src = Some((entry.path(), name));
        } else if name.ends_with(".js") && !name.ends_with("snippets.js") {
            // The single wasm-bindgen glue module (Trunk emits exactly one
            // top-level `.js` alongside the `_bg.wasm`).
            js_src = Some((entry.path(), name));
        }
    }

    let (wasm_path, wasm_name) =
        wasm_src.context("SPA dist has no *_bg.wasm (did `trunk build` run?)")?;
    let (js_path, _) = js_src.context("SPA dist has no wasm-bindgen *.js glue")?;
    let (css_path, css_name) = css_src.context("SPA dist has no *.css stylesheet")?;

    // Reuse the wasm hash for the js name so the pair stays grouped, and the
    // css hash for the stylesheet. Hash extraction is best-effort: the names
    // are immutable regardless, so any unparsed name falls back to the
    // dist filename.
    let hash = wasm_name
        .strip_suffix("_bg.wasm")
        .and_then(|stem| stem.rsplit('-').next())
        .unwrap_or("spa");
    let css_hash = css_name
        .strip_suffix(".css")
        .and_then(|stem| stem.rsplit('-').next())
        .unwrap_or(hash);

    let wasm_rel = format!("web/app-{hash}_bg.wasm");
    let js_rel = format!("web/app-{hash}.js");
    let css_rel = format!("web/style-{css_hash}.css");

    copy_into(&wasm_path, output_dir, &wasm_rel, written)?;
    copy_into(&js_path, output_dir, &js_rel, written)?;
    copy_into(&css_path, output_dir, &css_rel, written)?;

    Ok(SpaAssets {
        js: js_rel,
        wasm: wasm_rel,
        css: css_rel,
    })
}

/// Copy one source file to `relative_path` under `output_dir`, recording it
/// in `written`.
fn copy_into(
    source: &Path,
    output_dir: &Path,
    relative_path: &str,
    written: &mut Vec<PathBuf>,
) -> Result<()> {
    let dest = output_dir.join(relative_path);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::copy(source, &dest)
        .with_context(|| format!("copying {} to {}", source.display(), dest.display()))?;
    written.push(dest);
    Ok(())
}
