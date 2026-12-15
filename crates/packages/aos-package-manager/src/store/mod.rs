//! Nix store interactions: NAR import, validity checks, and GC roots.
//!
//! This module is apm's boundary with the Nix store, shelling out to
//! `nix` and `nix-store` (with [`aos_management_nix_env`] for AOS store routing):
//!
//! - [`import::import_nar`] preserves signed narinfo metadata for ordinary users
//!   through `nix copy` and the destination store's trusted signing policy.
//!   Privileged AOS management retains its local export-format import.
//! - [`filter_missing`] checks which closure members still need downloading
//!   (`nix-store --check-validity`).
//! - [`gc_roots::create_gc_roots`] maintains the per-generation
//!   symlink farms (`gen-N/usr/<hash>` for package outputs, `gen-N/src/<hash>`
//!   for source derivations) that keep installed paths alive across GC.
//! - [`closure_paths`] / [`direct_references`] query the on-disk reference
//!   graph for removal and dependency commands.

mod gc_roots;
mod import;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use aos_nix::aos_management_nix_env;

pub use gc_roots::{create_gc_roots, create_image_gc_roots, reconcile_image_gc_roots};
pub use import::import_nar;

#[cfg(test)]
use aos_nar::export::ExportTrailer;
#[cfg(test)]
use aos_nar::info::{self as narinfo, NarInfo};
#[cfg(test)]
use aos_registry_format::consumer::PackageMeta;
#[cfg(test)]
use gc_roots::{atomic_symlink, image_roots, retained_image_generations};
#[cfg(test)]
use import::{parse_import_output, stage_import_cache, stream_privileged_nar_export};

/// Executes a Nix CLI binary on the blocking pool with AOS store environment
/// routing and bounded output capture.
pub(super) async fn run_nix_bounded(
    program: &'static str,
    args: Vec<String>,
    limits: aos_proc::CommandLimits<'static>,
    context: String,
) -> Result<aos_proc::CommandOutput> {
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(program);
        command.envs(aos_management_nix_env()).args(&args);
        aos_proc::run_bounded(command, &limits)
    })
    .await
    .context("bounded nix command task panicked")?
    .with_context(|| context)
}

// Store path validity checking

/// Check which store paths from a list are missing (not yet in the store).
///
/// For each path, runs `nix-store --check-validity <path>` which exits 0
/// if valid, non-zero if missing. Returns only the missing paths.
///
/// This does NOT use `server::store::NixStore` since that is a different
/// abstraction for the cache server. Instead it runs `nix-store` directly.
///
/// # Errors
///
/// Returns an error if `nix-store` cannot be spawned. A non-zero exit for a
/// path is not an error -- it marks the path as missing.
pub async fn filter_missing(store_paths: &[String]) -> Result<Vec<String>> {
    const CHECK_VALIDITY_TIMEOUT: Duration = Duration::from_secs(60);
    let mut missing = Vec::new();

    for path in store_paths {
        let limits = aos_proc::CommandLimits::new()
            .timeout(CHECK_VALIDITY_TIMEOUT)
            .max_stdout_bytes(4096)
            .max_stderr_bytes(4096);
        let output = run_nix_bounded(
            "nix-store",
            vec!["--check-validity".to_owned(), path.clone()],
            limits,
            format!("running nix-store --check-validity {path}"),
        )
        .await?;

        if !output.status.success() {
            missing.push(path.clone());
        }
    }

    Ok(missing)
}

// Store closure queries

/// Walk the store reference graph for a store path.
///
/// Runs `nix-store -qR <path>` to get the full transitive closure.
/// Returns one store path per line.
///
/// # Errors
///
/// Returns an error if `nix-store` cannot be spawned or exits non-zero
/// (e.g. the path is not valid in the store).
pub async fn closure_paths(store_path: &str) -> Result<Vec<String>> {
    let output = run_nix_bounded(
        "nix-store",
        vec!["-qR".to_owned(), store_path.to_owned()],
        aos_proc::CommandLimits::new().stdout_policy(aos_proc::CapturePolicy::Reject),
        format!("running nix-store -qR {store_path}"),
    )
    .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nix-store -qR failed for {store_path}: {}", stderr.trim());
    }

    Ok(parse_path_lines(&String::from_utf8_lossy(&output.stdout)))
}

/// Query direct references of a single store path.
///
/// Runs `nix-store -q --references <path>`.
///
/// # Errors
///
/// Returns an error if `nix-store` cannot be spawned or exits non-zero
/// (e.g. the path is not valid in the store).
pub async fn direct_references(store_path: &str) -> Result<Vec<String>> {
    let output = run_nix_bounded(
        "nix-store",
        vec![
            "-q".to_owned(),
            "--references".to_owned(),
            store_path.to_owned(),
        ],
        aos_proc::CommandLimits::new().stdout_policy(aos_proc::CapturePolicy::Reject),
        format!("running nix-store -q --references {store_path}"),
    )
    .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "nix-store -q --references failed for {store_path}: {}",
            stderr.trim()
        );
    }

    Ok(parse_path_lines(&String::from_utf8_lossy(&output.stdout)))
}

/// Parse newline-separated store paths from command output.
fn parse_path_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .map(|line| line.to_string())
        .collect()
}

#[cfg(test)]
mod tests;
