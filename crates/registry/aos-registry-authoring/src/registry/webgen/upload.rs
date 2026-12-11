//! Static web-surface directory walking and multi-destination uploads.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix_cache::backend::{self, AuthOptions};

/// `Cache-Control` for the mutable web-surface files (every file this
/// generator emits — none are hash-named yet).
const WEB_CACHE_CONTROL: &str = "public, max-age=60, must-revalidate";

/// Upload a generated web surface directory to one destination.
///
/// Walks `output_dir` recursively and pushes every file through the cache
/// backend selected by `upload_url`'s scheme (`file://`, S3-style object
/// stores, …) with the per-file `Content-Type` the web surface expects and
/// the mutable `Cache-Control` (all generated files are pointers today, not
/// hash-named immutable assets — those arrive with the SPA dist).
///
/// # Errors
///
/// Returns an error if the backend cannot be constructed for `upload_url`,
/// a local file cannot be read, or any upload request fails.
pub async fn upload_web_surface(
    output_dir: &Path,
    upload_url: &str,
    auth: &AuthOptions,
    printer: &Printer,
) -> Result<()> {
    let backend = backend::from_url(upload_url, auth).await?;
    let mut files = Vec::new();
    collect_web_files(output_dir, output_dir, &mut files)?;
    files.sort();
    let total_bytes = files.iter().try_fold(0_u64, |total, relative_path| {
        let size = output_dir
            .join(relative_path)
            .metadata()
            .with_context(|| format!("reading size of {relative_path}"))?
            .len();
        total
            .checked_add(size)
            .context("web upload byte total overflow")
    })?;
    let progress = printer.transfer("Uploading registry web surface", total_bytes);

    for relative_path in &files {
        let source = output_dir.join(relative_path);
        let size = source
            .metadata()
            .with_context(|| format!("reading size of {relative_path}"))?
            .len();
        backend
            .put_static_file(
                relative_path,
                &source,
                Some(web_content_type(relative_path)),
                Some(WEB_CACHE_CONTROL),
                None,
                None,
            )
            .await
            .with_context(|| format!("uploading {relative_path}"))?;
        progress.inc(size);
    }
    progress.finish();

    printer.success(&format!("Uploaded web surface files to {upload_url}"));
    Ok(())
}

/// Upload a generated web surface to every destination URL.
///
/// Destinations are attempted independently; a failure on one does not stop
/// uploads to the others.
///
/// # Errors
///
/// Returns an error aggregating all per-destination failures when any
/// upload fails.
pub async fn upload_web_surface_to_all(
    output_dir: &Path,
    upload_urls: &[String],
    auth: &AuthOptions,
    printer: &Printer,
) -> Result<()> {
    let mut failures = Vec::new();
    for upload_url in upload_urls {
        if let Err(err) = upload_web_surface(output_dir, upload_url, auth, printer).await {
            failures.push(format!("{upload_url}: {err:#}"));
        }
    }
    if !failures.is_empty() {
        bail!(
            "web surface upload failed for {}/{} destination(s):\n{}",
            failures.len(),
            upload_urls.len(),
            failures.join("\n")
        );
    }
    Ok(())
}

/// Recursively collect every file under `dir` as a `/`-joined path relative
/// to `root`.
fn collect_web_files(root: &Path, dir: &Path, files: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_web_files(root, &path, files)?;
        } else if path.is_file() {
            let relative = path
                .strip_prefix(root)
                .with_context(|| format!("{} is not under {}", path.display(), root.display()))?;
            let relative = relative
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("path is not UTF-8: {}", path.display()))?
                .replace(std::path::MAIN_SEPARATOR, "/");
            files.push(relative);
        }
    }
    Ok(())
}

/// Pick a `Content-Type` for a generated web-surface file by extension.
pub(super) fn web_content_type(relative_path: &str) -> &'static str {
    if relative_path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if relative_path.ends_with(".json") {
        "application/json"
    } else if relative_path.ends_with(".css") {
        "text/css"
    } else if relative_path.ends_with(".js") {
        "text/javascript"
    } else if relative_path.ends_with(".wasm") {
        "application/wasm"
    } else {
        "application/octet-stream"
    }
}
