//! Streaming NAR and AOSP pack import with safety validation and temporary GC
//! root registration.

use std::path::Path;
use std::process::Stdio;

use tokio::io::{AsyncRead, AsyncSeekExt};
use tokio::process::Command;

use aos_nix::{StoreHash, aos_nix_env};

use crate::pack;
use crate::routes::AppState;
use crate::views::ViewManager;

use super::OpsError;

/// Imports a `nix-store --export` stream from `reader` and validates that the
/// imported store path satisfies the `.drv`-or-CA safety policy.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if `nix-store --import` rejects the
/// payload or the imported path fails safety validation, or
/// [`OpsError::Internal`] for subprocess/I/O failures.
pub async fn import_nar_reader<R>(reader: &mut R) -> Result<String, OpsError>
where
    R: AsyncRead + Unpin,
{
    const MAX_IMPORT_STDOUT_BYTES: usize = 64 * 1024;
    const MAX_IMPORT_STDERR_BYTES: usize = 256 * 1024;

    let mut command = Command::new("nix-store");
    command
        .envs(aos_nix_env())
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut guard = aos_proc::AsyncProcessGroupGuard::spawn(&mut command).map_err(|error| {
        tracing::error!(%error, "failed to spawn nix-store --import");
        OpsError::Internal(format!("spawning nix-store --import: {error}"))
    })?;

    let stdin = guard.take_stdin();
    let stdout = guard
        .take_stdout()
        .ok_or_else(|| OpsError::Internal("nix-store --import stdout unavailable".to_string()))?;
    let stderr = guard
        .take_stderr()
        .ok_or_else(|| OpsError::Internal("nix-store --import stderr unavailable".to_string()))?;

    // Stream stdin, drain bounded stdout/stderr, and wait for exit concurrently
    // so full stdout/stderr pipes can never deadlock the stdin copy.
    let write_stdin = async {
        let Some(mut pipe) = stdin else {
            return Ok::<(), std::io::Error>(());
        };
        let copy_res = tokio::io::copy(reader, &mut pipe).await;
        drop(pipe);
        match copy_res {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(error),
        }
    };
    let read_stdout = aos_proc::read_async_bounded_draining(stdout, MAX_IMPORT_STDOUT_BYTES);
    let read_stderr = aos_proc::read_async_bounded_draining(stderr, MAX_IMPORT_STDERR_BYTES);
    let wait_child = guard.wait();

    let (write_res, stdout_res, stderr_res, status_res) =
        tokio::join!(write_stdin, read_stdout, read_stderr, wait_child);

    let status = status_res.map_err(|error| {
        tracing::error!(%error, "failed waiting for nix-store --import");
        OpsError::Internal(format!("waiting for nix-store --import: {error}"))
    })?;
    let (stdout_bytes, _stdout_truncated) = stdout_res.map_err(|error| {
        tracing::error!(%error, "failed reading nix-store --import stdout");
        OpsError::Internal(format!("reading nix-store --import stdout: {error}"))
    })?;
    let (stderr_bytes, _stderr_truncated) = stderr_res.map_err(|error| {
        tracing::error!(%error, "failed reading nix-store --import stderr");
        OpsError::Internal(format!("reading nix-store --import stderr: {error}"))
    })?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        tracing::error!(%stderr, "nix-store --import failed");
        return Err(OpsError::InvalidArgument(format!(
            "nix-store --import failed: {stderr}"
        )));
    }

    write_res.map_err(|error| {
        tracing::error!(%error, "failed to write NAR to nix-store");
        OpsError::Internal(format!("writing NAR to nix-store: {error}"))
    })?;

    let imported = String::from_utf8_lossy(&stdout_bytes).trim().to_string();

    if let Err(reason) = pack::validate_imported_path(&imported).await {
        tracing::warn!(path = %imported, %reason, "imported path rejected");
        return Err(OpsError::InvalidArgument(reason));
    }

    tracing::info!(path = %imported, "store path imported");
    Ok(imported)
}

/// Imports a spooled NAR file starting at byte `offset` (e.g. `0` for RPC
/// spools or [`crate::upload_session::HEADER_LENGTH`] for REST resumable
/// sessions).
///
/// Opens the file with `O_NOFOLLOW | O_CLOEXEC`.
///
/// # Errors
///
/// Returns [`OpsError::Internal`] if opening or seeking the spool file fails,
/// or any error returned by [`import_nar_reader`].
pub async fn import_nar_file_with_offset(path: &Path, offset: u64) -> Result<String, OpsError> {
    let mut file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to open completed upload");
            OpsError::Internal(format!("opening completed upload: {error}"))
        })?;

    if offset > 0 {
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|error| {
                tracing::error!(%error, "failed to seek completed upload");
                OpsError::Internal(format!("reading completed upload header: {error}"))
            })?;
    }

    import_nar_reader(&mut file).await
}

/// Validates the imported store path identity (when `expected_hash` is given)
/// and creates a best-effort temporary GC root in `view`.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if the imported path does not parse as
/// a valid store path or does not match `expected_hash`.
pub fn register_imported_nar(
    views: &ViewManager,
    view: &str,
    imported: String,
    expected_hash: Option<&StoreHash>,
) -> Result<String, OpsError> {
    let imported_hash = StoreHash::from_store_path(&imported).map_err(|error| {
        tracing::warn!(path = %imported, %error, "import returned an invalid store path");
        OpsError::InvalidArgument("import returned an invalid store path".to_string())
    })?;

    if let Some(expected) = expected_hash
        && &imported_hash != expected
    {
        tracing::warn!(
            path = %imported,
            expected = %expected,
            actual = %imported_hash,
            "import returned a different store identity"
        );
        return Err(OpsError::InvalidArgument(
            "imported store identity does not match request".to_string(),
        ));
    }

    if let Err(error) = views.create_tmp_root(view, &imported_hash, &imported) {
        tracing::warn!(view = %view, path = %imported, %error, "failed to create tmp GC root");
    }

    Ok(imported)
}

/// Outcome of importing an AOSP pack into a view.
#[derive(Debug, Clone)]
pub struct PackImportResult {
    /// Number of pack entries accepted.
    pub accepted: usize,
    /// Imported Nix store paths.
    pub paths: Vec<String>,
}

/// Parses an AOSP pack payload, imports all entries, and creates temporary GC
/// roots in `view`.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if pack parsing or import fails.
pub async fn import_pack_bytes(
    state: &AppState,
    view: &str,
    data: &[u8],
) -> Result<PackImportResult, OpsError> {
    let entries =
        pack::parse_pack(data, state.config.uploads.max_pack_entries).map_err(|error| {
            tracing::warn!(view = %view, %error, "invalid pack upload");
            OpsError::InvalidArgument(format!("invalid pack: {error}"))
        })?;

    let accepted = entries.len();
    let paths = pack::import_pack(&entries).await.map_err(|error| {
        tracing::error!(view = %view, %error, "pack import failed");
        OpsError::InvalidArgument(format!("pack import failed: {error}"))
    })?;

    for path in &paths {
        if let Ok(hash) = StoreHash::from_store_path(path)
            && let Err(error) = state.views.create_tmp_root(view, &hash, path)
        {
            tracing::warn!(
                view = %view,
                path = %path,
                %error,
                "failed to create tmp GC root for pack entry"
            );
        }
    }

    tracing::info!(
        view = %view,
        accepted,
        paths = paths.len(),
        "pack upload completed"
    );

    Ok(PackImportResult { accepted, paths })
}
