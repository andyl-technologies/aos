//! NAR import into the local Nix store.
//!
//! Unprivileged callers stage a private temporary binary cache and import via
//! `nix copy` so Nix's own trusted-signature policy applies verbatim.
//! Privileged management imports stream-decompressed export archives directly
//! into `nix-store --import` under bounded pipe capture and wall-clock limits.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aos_nar::export::ExportTrailer;
use aos_nar::info::{self as narinfo, NarInfo};
use aos_nix::aos_management_nix_env;

use crate::verify::verify_store_path;

use super::run_nix_bounded;

/// Maximum wall-clock duration for a single privileged `nix-store --import`.
const PRIVILEGED_IMPORT_TIMEOUT: Duration = Duration::from_secs(600);

/// Maximum stdout bytes accepted from `nix-store --import` (one store path per line).
const MAX_PRIVILEGED_IMPORT_STDOUT_BYTES: usize = 1024 * 1024;

/// Maximum stderr bytes retained from `nix-store --import` diagnostics.
const MAX_PRIVILEGED_IMPORT_STDERR_BYTES: usize = 256 * 1024;

/// Polling cadence while waiting on a guarded `nix-store --import` child.
const PRIVILEGED_IMPORT_POLL_INTERVAL: Duration = Duration::from_millis(10);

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

/// Isolates the verified payload while retaining its signed path metadata.
pub(super) async fn stage_import_cache(
    nar_path: &Path,
    info: &NarInfo,
) -> Result<tempfile::TempDir> {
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
pub(super) fn stream_privileged_nar_export(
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
/// `"/var/lib/aos/store/abc-foo-1.0"` -> `"/var/lib/aos/store"`.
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
/// The output may contain multiple lines (one per imported path). The last
/// non-empty line is the top-level path we care about.
pub(super) fn parse_import_output(stdout: &str) -> Result<String> {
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
