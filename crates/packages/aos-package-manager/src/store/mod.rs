//! Nix store interactions: NAR import, validity checks, and GC roots.
//!
//! This module is apm's boundary with the Nix store, shelling out to
//! `nix` and `nix-store` (with [`aos_management_nix_env`] for AOS store routing):
//!
//! - [`import_nar`] preserves signed narinfo metadata for ordinary users
//!   through `nix copy` and the destination store's trusted signing policy.
//!   Privileged AOS management retains its local export-format import.
//! - [`filter_missing`] checks which closure members still need downloading
//!   (`nix-store --check-validity`).
//! - [`create_gc_roots`] maintains the per-generation
//!   symlink farms (`gen-N/usr/<hash>` for package outputs, `gen-N/src/<hash>`
//!   for source derivations) that keep installed paths alive across GC.
//! - [`closure_paths`] / [`direct_references`] query the on-disk reference
//!   graph for removal and dependency commands.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use aos_nar::export::ExportTrailer;
use aos_nar::info::{self as narinfo, NarInfo};
use aos_nix::aos_management_nix_env;

use super::registry::store_path_hash;
use super::verify::verify_store_path;
use aos_registry_format::consumer::PackageMeta;

// NAR import

/// Imports a downloaded NAR with its complete cache metadata.
///
/// Ordinary users copy from a private temporary binary cache, preserving
/// signatures for the destination store's trust policy. The client neither
/// supplies trusted keys nor disables signature checks. Dependencies must
/// already be valid in the destination store; download results are imported
/// in dependency order.
///
/// Privileged AOS management retains its local export import, after callers
/// authenticate the payload through the registry's provenance policy. It
/// streams archive decoding into Nix without retaining the full NAR in memory
/// or writing a decompressed copy beside the cache entry.
///
/// # Errors
///
/// Returns an error when cache staging fails, Nix rejects the import (including
/// missing or untrusted signatures), or a privileged export cannot be decoded.
pub async fn import_nar(nar_path: &Path, info: &NarInfo) -> Result<String> {
    if rustix::process::geteuid().is_root() {
        return import_privileged_nar(
            nar_path,
            &info.store_path,
            &info.references,
            info.deriver.as_deref(),
            &info.compression,
            info.nar_size,
        )
        .await;
    }

    let cache = stage_import_cache(nar_path, info).await?;
    let cache_url = url::Url::from_directory_path(cache.path())
        .map_err(|()| anyhow::anyhow!("temporary cache path cannot be expressed as a file URL"))?;
    let output = run_nix_bounded(
        "nix",
        vec![
            "--extra-experimental-features".to_owned(),
            "nix-command".to_owned(),
            "copy".to_owned(),
            "--from".to_owned(),
            cache_url.as_str().to_owned(),
            "--no-recursive".to_owned(),
            info.store_path.clone(),
        ],
        aos_proc::CommandLimits::new(),
        "running nix copy from the staged NAR cache".to_owned(),
    )
    .await?;

    if !output.status.success() {
        bail!(
            "Nix rejected import of {}: {}",
            info.store_path,
            String::from_utf8_lossy(&output.stderr).trim(),
        );
    }

    Ok(info.store_path.clone())
}

async fn run_nix_bounded(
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

/// Isolates the verified payload while retaining its signed path metadata.
async fn stage_import_cache(nar_path: &Path, info: &NarInfo) -> Result<tempfile::TempDir> {
    let cache = tokio::task::spawn_blocking(|| {
        tempfile::Builder::new()
            .prefix("apm-import-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .context("creating private NAR import cache")
    })
    .await
    .context("NAR import cache staging task panicked")??;
    let payload_url = "payload.nar";
    tokio::fs::copy(nar_path, cache.path().join(payload_url))
        .await
        .context("staging NAR payload for import")?;

    // URL is transport metadata, excluded from the signed Nix fingerprint.
    // Keep path identity, NAR hash/size, references, and every signature intact.
    let mut staged_info = info.clone();
    staged_info.url = payload_url.to_owned();
    tokio::fs::write(
        cache
            .path()
            .join(format!("{}.narinfo", narinfo::store_hash(&info.store_path))),
        narinfo::format(&staged_info),
    )
    .await
    .context("staging signed narinfo for import")?;
    tokio::fs::write(
        cache.path().join("nix-cache-info"),
        aos_nar::cache::nix_cache_info(&store_dir_of(&info.store_path), 40),
    )
    .await
    .context("staging binary cache identity")?;

    Ok(cache)
}

fn parse_privileged_nar_codec(compression: &str) -> Result<aos_archive::Codec> {
    match compression {
        "none" => Ok(aos_archive::Codec::None),
        "zstd" => Ok(aos_archive::Codec::Zstd),
        "xz" => Ok(aos_archive::Codec::Xz),
        other => bail!("unsupported NAR compression '{other}'"),
    }
}

/// Streams a (possibly compressed) NAR file plus its Nix export framing and
/// trailer into `writer`, bounding decompressed output to `max_nar_bytes` and
/// bounding XZ decoder memory through `aos-archive`.
fn stream_privileged_nar_export(
    nar_path: &Path,
    compression: &str,
    max_nar_bytes: u64,
    trailer: &ExportTrailer,
    writer: &mut impl std::io::Write,
) -> Result<()> {
    use std::io::BufReader;

    let codec = parse_privileged_nar_codec(compression)?;
    let file = std::fs::File::open(nar_path)
        .with_context(|| format!("opening NAR {}", nar_path.display()))?;
    let buffered = BufReader::new(file);

    // Path-follows marker expected by `nix-store --import`.
    writer
        .write_all(&1u64.to_le_bytes())
        .context("writing import path marker")?;

    aos_archive::decompress_to_writer(
        buffered,
        writer,
        codec,
        aos_archive::DecodeLimits::new(max_nar_bytes),
    )
    .with_context(|| format!("decompressing {compression} NAR {}", nar_path.display()))?;

    trailer.write_to(writer)?;
    // End-of-stream marker expected by `nix-store --import`.
    writer
        .write_all(&0u64.to_le_bytes())
        .context("writing import end marker")?;
    Ok(())
}

/// Maximum wall-clock duration for a single privileged `nix-store --import`.
const PRIVILEGED_IMPORT_TIMEOUT: Duration = Duration::from_secs(600);

/// Maximum stdout bytes accepted from `nix-store --import` (one store path per line).
const MAX_PRIVILEGED_IMPORT_STDOUT_BYTES: usize = 1024 * 1024;

/// Maximum stderr bytes retained from `nix-store --import` diagnostics.
const MAX_PRIVILEGED_IMPORT_STDERR_BYTES: usize = 256 * 1024;

/// Polling cadence while waiting on a guarded `nix-store --import` child.
const PRIVILEGED_IMPORT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Runs a spawned `nix-store --import` command with bounded stdout/stderr
/// draining, process-group cleanup, and a wall-clock timeout while streaming
/// the NAR export into stdin.
fn run_bounded_streaming_import(
    mut command: std::process::Command,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    write_stdin: impl FnOnce(&mut std::process::ChildStdin) -> Result<()> + Send,
) -> Result<std::process::Output> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut guard =
        aos_proc::ProcessGroupGuard::spawn(&mut command).context("spawning nix-store --import")?;
    let mut stdin = guard
        .take_stdin()
        .context("no stdin for nix-store --import")?;
    let stdout_pipe = guard
        .take_stdout()
        .context("no stdout for nix-store --import")?;
    let mut stderr_pipe = guard
        .take_stderr()
        .context("no stderr for nix-store --import")?;

    let stdout_overflowed = AtomicBool::new(false);

    // Feed bounded chunks while concurrently draining bounded stdout/stderr
    // pipes. An importer refusal must not deadlock diagnostics behind a blocked
    // writer, and a runaway or hung importer is killed via its process group.
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let result = write_stdin(&mut stdin);
            drop(stdin);
            result
        });
        let stdout_reader = scope.spawn(|| {
            let result = aos_core::io::read_bounded(stdout_pipe, max_stdout_bytes);
            if result.is_err() {
                stdout_overflowed.store(true, Ordering::Release);
            }
            result
        });
        let stderr_reader = scope
            .spawn(move || aos_core::io::read_bounded_draining(&mut stderr_pipe, max_stderr_bytes));

        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            if let Some(status) = guard.try_wait().context("waiting for nix-store --import")? {
                break Some(status);
            }
            if stdout_overflowed.load(Ordering::Acquire) {
                let _ = guard.terminate(Duration::from_secs(1));
                break None;
            }
            if start.elapsed() >= timeout {
                timed_out = true;
                let _ = guard.terminate(Duration::from_secs(1));
                break None;
            }
            std::thread::sleep(PRIVILEGED_IMPORT_POLL_INTERVAL);
        };

        let stdout_result = stdout_reader
            .join()
            .map_err(|_| anyhow::anyhow!("NAR import stdout reader panicked"))?;
        let stderr_result = stderr_reader
            .join()
            .map_err(|_| anyhow::anyhow!("NAR import stderr reader panicked"))?;
        let write_result = writer
            .join()
            .map_err(|_| anyhow::anyhow!("NAR import writer panicked"))?;

        if timed_out {
            bail!("nix-store --import timed out after {}s", timeout.as_secs());
        }

        let stdout = stdout_result.context("reading nix-store --import stdout")?;
        let (stderr, _stderr_truncated) =
            stderr_result.context("reading nix-store --import stderr")?;

        let status = status.context("nix-store --import terminated after output limit exceeded")?;
        if status.success() {
            write_result.context("writing export stream")?;
        }

        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    })
}

/// Keeps privileged local management compatible with registry-authenticated NARs.
async fn import_privileged_nar(
    nar_path: &Path,
    expected_store_path: &str,
    references: &[String],
    deriver: Option<&str>,
    compression: &str,
    expected_nar_size: u64,
) -> Result<String> {
    parse_privileged_nar_codec(compression)?;

    // Resolve the store directory references are rooted under, so bare
    // basenames from the narinfo become full paths in the export trailer.
    let store_dir = store_dir_of(expected_store_path);
    let full_refs: Vec<String> = references
        .iter()
        .map(|r| resolve_store_path(r, &store_dir))
        .collect();
    let full_deriver = deriver.map(|d| resolve_store_path(d, &store_dir));

    let trailer = ExportTrailer::new(expected_store_path, full_refs, full_deriver);
    let nar_path_owned = nar_path.to_path_buf();
    let compression_owned = compression.to_string();

    // Stream decompressed NAR + trailer directly into `nix-store --import`.
    // aos_management_nix_env() routes the import at AOS_ROOT's store when set.
    let import_output = tokio::task::spawn_blocking(move || -> Result<std::process::Output> {
        let mut command = std::process::Command::new("nix-store");
        command.envs(aos_management_nix_env()).arg("--import");
        run_bounded_streaming_import(
            command,
            PRIVILEGED_IMPORT_TIMEOUT,
            MAX_PRIVILEGED_IMPORT_STDOUT_BYTES,
            MAX_PRIVILEGED_IMPORT_STDERR_BYTES,
            move |stdin| {
                stream_privileged_nar_export(
                    &nar_path_owned,
                    &compression_owned,
                    expected_nar_size,
                    &trailer,
                    stdin,
                )
            },
        )
    })
    .await
    .context("import task panicked")??;

    if !import_output.status.success() {
        let stderr = String::from_utf8_lossy(&import_output.stderr);
        bail!(
            "nix-store --import failed for {}: {}",
            nar_path.display(),
            stderr.trim()
        );
    }

    // Parse the imported store path from stdout (one path per line; take the
    // last non-empty line which is the top-level path).
    let stdout = String::from_utf8_lossy(&import_output.stdout);
    let imported_path = parse_import_output(&stdout)?;

    // Verify it matches what we expected.
    verify_store_path(&imported_path, expected_store_path)?;

    Ok(imported_path)
}

/// Derive the store directory from a full store path.
///
/// `"/var/lib/aos/store/abc-foo-1.0"` → `"/var/lib/aos/store"`.
/// Falls back to `/nix/store` when the path has no parent.
fn store_dir_of(store_path: &str) -> String {
    Path::new(store_path)
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/nix/store".to_string())
}

/// Resolve a narinfo reference (bare basename or full path) to a full path
/// rooted under `store_dir`.
fn resolve_store_path(reference: &str, store_dir: &str) -> String {
    if reference.starts_with('/') {
        reference.to_string()
    } else {
        format!("{store_dir}/{reference}")
    }
}

/// Extract the imported store path from `nix-store --import` stdout.
///
/// The output may contain multiple lines (one per imported path).  The last
/// non-empty line is the top-level path we care about.
fn parse_import_output(stdout: &str) -> Result<String> {
    let path = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string());

    match path {
        Some(p) if p.starts_with('/') => Ok(p),
        Some(p) => bail!("unexpected nix-store --import output: {p}"),
        None => bail!("nix-store --import produced no output"),
    }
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

// GC root management

/// Create GC roots for installed packages in a profile generation directory.
///
/// For each package:
///   `gen_dir/usr/{hash}` -> `{store_path}`
///
/// For packages with a non-empty `source_drv`:
///   `gen_dir/src/{drv_hash}` -> `{source_drv}`
///
/// For authenticated native deployment and reference artifacts:
///   `gen_dir/native/{artifact_hash}` -> `{artifact_store_path}`
///
/// Uses `std::os::unix::fs::symlink` for atomic symlink creation.
///
/// # Errors
///
/// Returns an error if a root directory cannot be created or a symlink cannot
/// be created or renamed into place.
pub fn create_gc_roots(gen_dir: &Path, packages: &[PackageMeta]) -> Result<()> {
    let usr_dir = gen_dir.join("usr");
    let src_dir = gen_dir.join("src");
    let native_dir = gen_dir.join("native");

    std::fs::create_dir_all(&usr_dir).with_context(|| format!("creating {}", usr_dir.display()))?;
    std::fs::create_dir_all(&src_dir).with_context(|| format!("creating {}", src_dir.display()))?;
    std::fs::create_dir_all(&native_dir)
        .with_context(|| format!("creating {}", native_dir.display()))?;

    for meta in packages {
        // Create usr/{hash} -> store_path
        let hash = store_path_hash(&meta.store_path);
        let usr_link = usr_dir.join(hash);
        atomic_symlink(&meta.store_path, &usr_link).with_context(|| {
            format!(
                "creating GC root {} -> {}",
                usr_link.display(),
                meta.store_path
            )
        })?;

        // Create src/{drv_hash} -> source_drv (if source_drv is non-empty)
        if !meta.source_drv.is_empty() {
            let drv_hash = store_path_hash(&meta.source_drv);
            let src_link = src_dir.join(drv_hash);
            atomic_symlink(&meta.source_drv, &src_link).with_context(|| {
                format!(
                    "creating GC root {} -> {}",
                    src_link.display(),
                    meta.source_drv
                )
            })?;
        }

        for artifact in [meta.deployment.as_ref(), meta.module_documentation.as_ref()]
            .into_iter()
            .flatten()
        {
            let artifact_link = native_dir.join(store_path_hash(&artifact.store_path));
            atomic_symlink(&artifact.store_path, &artifact_link).with_context(|| {
                format!(
                    "creating native artifact GC root {}",
                    artifact_link.display()
                )
            })?;
        }
    }

    Ok(())
}

/// Creates roots for every immutable input needed by one retained image.
///
/// The native library, input descriptor, boot contract, system payload, and
/// executor remain independently rooted even when another image is active.
///
/// # Errors
/// Returns an error when a root cannot be created or replaced atomically.
pub fn create_image_gc_roots(
    image_gen_dir: &Path,
    image: &crate::types::ImageGeneration,
) -> Result<()> {
    std::fs::create_dir_all(image_gen_dir)?;
    for (name, path) in image_roots(image) {
        atomic_symlink(path, &image_gen_dir.join(name))?;
    }
    crate::sysroot_info::sync_directory(image_gen_dir)
}

fn image_roots(image: &crate::types::ImageGeneration) -> [(&str, &str); 5] {
    [
        ("module-library", &image.module_library.store_path),
        ("evaluation-descriptor", &image.evaluation_descriptor),
        ("boot-artifact-contract", &image.boot_artifact_contract),
        ("toplevel", &image.toplevel),
        ("native-executor", &image.native_executor_ref),
    ]
}

/// Keeps exact generations referenced by retained native deployment inputs.
fn retained_image_generations(
    images: &crate::types::ImageGenerationState,
    retained_inputs: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<u32> {
    let mut keep = std::collections::BTreeSet::from([images.running]);
    keep.extend(images.pending);
    if let Some(rollout) = &images.active_rollout {
        keep.extend([rollout.prior, rollout.candidate]);
    }
    for image in &images.generations {
        // Native deployment roots already preserve shared libraries and executors.
        // Only an image-specific locator retains that image's remaining payload.
        if [
            image.evaluation_descriptor.as_str(),
            image.toplevel.as_str(),
            image.boot_artifact_contract.as_str(),
        ]
        .iter()
        .any(|path| {
            retained_inputs.iter().any(|root| {
                *path == root
                    || path
                        .strip_prefix(root.as_str())
                        .is_some_and(|suffix| suffix.starts_with('/'))
            })
        }) {
            keep.insert(image.number);
        }
    }

    // Keep the latest earlier image with a distinct native library as the
    // recovery floor. Content identity replaces a manually incremented ABI.
    if let Some(running) = images.running_generation()
        && let Some(previous) = images
            .generations
            .iter()
            .filter(|image| {
                image.number < running.number && image.module_library != running.module_library
            })
            .max_by_key(|image| image.number)
    {
        keep.insert(previous.number);
    }
    keep
}

/// Reconciles image roots with running, pending, recovery, and retained inputs.
///
/// Referenced native generation inputs and one earlier distinct module library
/// remain available. No artifact is downloaded by this operation.
///
/// # Errors
/// Returns an error when required artifacts are unavailable or durable root
/// creation or removal fails.
pub fn reconcile_image_gc_roots(
    image_profile: &Path,
    images: &crate::types::ImageGenerationState,
    retained_inputs: &std::collections::BTreeSet<String>,
) -> Result<()> {
    images
        .running_generation()
        .context("image state has no running generation")?;
    let keep = retained_image_generations(images, retained_inputs);
    for image in &images.generations {
        let directory = image_profile.join(format!("image-gen-{}", image.number));
        if keep.contains(&image.number) {
            for (name, path) in image_roots(image) {
                ensure!(
                    Path::new(path).exists(),
                    "retained image generation {} {name} is unavailable: {path}",
                    image.number
                );
            }
            create_image_gc_roots(&directory, image)?;
        } else {
            for (name, _) in image_roots(image) {
                let root = directory.join(name);
                match std::fs::remove_file(&root) {
                    Ok(()) => crate::sysroot_info::sync_directory(&directory)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("removing obsolete image root {}", root.display())
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Create a symlink atomically by writing to a temp name and renaming.
///
/// On Unix, `std::os::unix::fs::symlink` itself is atomic, but if the link
/// already exists we need to replace it.  We create a temporary symlink next
/// to the target and rename over.
fn atomic_symlink(target: &str, link_path: &Path) -> Result<()> {
    // If the symlink already points to the correct target, nothing to do.
    if let Ok(existing) = std::fs::read_link(link_path)
        && existing.to_string_lossy() == target
    {
        return Ok(());
    }

    aos_fs::atomic_symlink(
        Path::new(target),
        link_path,
        aos_fs::OverwritePolicy::Replace,
        aos_fs::Durability::Full,
    )
    .with_context(|| format!("atomically linking {} -> {target}", link_path.display()))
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
