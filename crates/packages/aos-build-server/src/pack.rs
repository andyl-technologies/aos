//! The AOS pack wire format ("AOSP") and pack import.
//!
//! A *pack* batches multiple NAR-serialized store paths into one upload so
//! a client can push a whole closure in a single
//! `POST /{view}/upload-pack` request instead of one PUT per path.
//!
//! # Wire format (version 1, all integers big-endian)
//!
//! ```text
//! header:   "AOSP" magic (4) | version u32 (4) | entry count u32 (4)
//! entry *N: store hash, 32 hex ASCII bytes | NAR size u64 (8) | NAR data
//! trailer:  SHA-256 digest of everything before it (32)
//! ```
//!
//! [`create_pack`] and [`parse_pack`] round-trip this format;
//! [`import_pack`] feeds each entry to `nix-store --import` and then
//! security-screens the resulting paths with [`validate_imported_path`],
//! which only admits `.drv` files and content-addressed (fixed-output)
//! paths — anything else could smuggle arbitrary binaries into the store
//! under an input-addressed name.

use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub use aos_nar::pack::PackPath;
use aos_nix::aos_nix_env;

/// Maximum wall-clock time permitted for importing a single pack entry.
const PACK_ENTRY_IMPORT_TIMEOUT: Duration = Duration::from_secs(300);

/// Grace period between `SIGTERM` and `SIGKILL` when a pack entry import times out.
const PACK_IMPORT_KILL_GRACE: Duration = Duration::from_secs(5);

/// Maximum stdout bytes captured from `nix-store --import` (64 KiB).
const MAX_IMPORT_STDOUT_BYTES: usize = 64 * 1024;

/// Maximum stderr bytes retained from `nix-store --import` for diagnostics (256 KiB).
const MAX_IMPORT_STDERR_BYTES: usize = 256 * 1024;

/// Parses a pack from its wire format into its entries using [`aos_nar::pack::parse_pack`].
///
/// # Errors
///
/// Returns a descriptive message if the pack fails integrity, framing, policy,
/// or memory-reservation checks.
pub fn parse_pack(data: &[u8], maximum_entries: usize) -> Result<Vec<PackPath>, String> {
    aos_nar::pack::parse_pack(data, maximum_entries).map_err(|error| error.to_string())
}

/// Serializes entries into the pack wire format using [`aos_nar::pack::create_pack`].
///
/// # Errors
///
/// Returns a descriptive message if any store hash is not 32 ASCII bytes or the
/// entry count overflows `u32`.
pub fn create_pack(entries: &[PackPath]) -> Result<Vec<u8>, String> {
    aos_nar::pack::create_pack(entries).map_err(|error| error.to_string())
}

/// Validates that an imported store path is safe to accept.
///
/// Only two classes of path are admitted:
///
/// - `.drv` files — build recipes, not binaries, so always safe; and
/// - content-addressed (fixed-output) paths, detected by the presence of a
///   `ca` field in `nix path-info --json` output — their store hash is
///   derived from their contents, so a client cannot substitute malicious
///   bytes under a trusted name.
///
/// Everything else (regular input-addressed build outputs) is rejected;
/// such paths must be produced by the server's own builds instead of being
/// uploaded directly.
///
/// Note this consults the Nix store, so the path must already be imported
/// when called (it is used post-import to vet `nix-store --import` results).
///
/// # Errors
///
/// Returns a reason string if the path is neither a `.drv` nor
/// content-addressed, or if `nix path-info` cannot be run or its output
/// cannot be parsed.
pub async fn validate_imported_path(store_path: &str) -> Result<(), String> {
    // .drv files are always safe (they're build recipes, not binaries)
    if store_path.ends_with(".drv") {
        return Ok(());
    }

    // Check if the path is content-addressed by querying nix path-info.
    // Content-addressed paths have a "ca" field in their narinfo.
    //
    // `nix path-info` is part of the "new" CLI and only runs when the
    // `nix-command` experimental feature is enabled — without it the
    // process exits non-zero with `error: experimental Nix feature
    // 'nix-command' is disabled` on stderr. The aos rootfs ships no
    // system-wide `nix.conf`, so we have to opt in per-invocation.
    let mut command = Command::new("nix");
    command.envs(aos_nix_env()).args([
        "--extra-experimental-features",
        "nix-command",
        "path-info",
        "--json",
        store_path,
    ]);
    let limits = aos_proc::CommandLimits::new().stdout_policy(aos_proc::CapturePolicy::Reject);
    let output = aos_proc::run_bounded_async(command, &limits)
        .await
        .map_err(|e| format!("failed to query path info: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "nix path-info failed for {store_path}: {}",
            stderr.trim()
        ));
    }

    let json_str = String::from_utf8_lossy(&output.stdout);
    // nix path-info --json returns an array of objects or {path: {info}} format
    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).map_err(|e| format!("failed to parse path info: {e}"))?;

    // Check for "ca" field which indicates content-addressed / fixed-output
    let has_ca = if let Some(arr) = parsed.as_array() {
        arr.first().and_then(|obj| obj.get("ca")).is_some()
    } else if let Some(obj) = parsed.as_object() {
        // Some versions return {path: {info}} format
        obj.values().next().and_then(|v| v.get("ca")).is_some()
    } else {
        false
    };

    if has_ca {
        Ok(())
    } else {
        tracing::warn!(path = %store_path, "imported path rejected: not .drv or content-addressed");
        Err(format!(
            "rejected: {store_path} is neither a .drv nor a content-addressed path"
        ))
    }
}

/// Runs one bounded `nix-store --import`-style command, streaming `nar_data` to
/// stdin concurrently with bounded stdout/stderr capture under a hard timeout.
///
/// Fails closed if the child times out, exits non-zero, rejects stdin before
/// EOF, or exceeds the stdout capture bound. When the child exits non-zero and
/// stdin writing also fails (for example `BrokenPipe`), the child's stderr
/// diagnostic is preserved.
async fn run_import_entry(
    mut command: Command,
    nar_data: &[u8],
    timeout: Duration,
    kill_grace: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<String, String> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut guard = aos_proc::AsyncProcessGroupGuard::spawn(&mut command)
        .map_err(|e| format!("failed to spawn nix-store --import: {e}"))?;
    let pgid = guard.id();

    let mut stdin = guard
        .take_stdin()
        .ok_or_else(|| "no stdin on child process".to_string())?;
    let stdout = guard
        .take_stdout()
        .ok_or_else(|| "no stdout on child process".to_string())?;
    let stderr = guard
        .take_stderr()
        .ok_or_else(|| "no stderr on child process".to_string())?;

    let run_future = async {
        let write_stdin = async {
            stdin.write_all(nar_data).await?;
            stdin.shutdown().await?;
            drop(stdin);
            Ok::<(), std::io::Error>(())
        };
        let read_stdout = aos_proc::read_async_bounded_draining(stdout, max_stdout_bytes);
        let read_stderr = aos_proc::read_async_bounded_draining(stderr, max_stderr_bytes);
        let wait_child = async {
            let child = guard
                .child_mut()
                .ok_or_else(|| std::io::Error::other("guarded child missing"))?;
            let status = child.wait().await?;
            // Kill any surviving grandchildren holding pipes open so stdout/stderr
            // readers observe EOF cleanly.
            if let Some(pgid) = pgid {
                aos_proc::terminate_pgid_immediately(pgid);
            }
            Ok::<std::process::ExitStatus, std::io::Error>(status)
        };

        tokio::join!(write_stdin, read_stdout, read_stderr, wait_child)
    };

    let (stdin_result, stdout_result, stderr_result, status_result) =
        match tokio::time::timeout(timeout, run_future).await {
            Ok(results) => results,
            Err(_) => {
                let _ = guard.terminate(kill_grace).await;
                return Err(format!("nix-store --import timed out after {timeout:?}"));
            }
        };

    let status = status_result.map_err(|e| format!("waiting for nix-store --import: {e}"))?;
    let (stdout_bytes, stdout_truncated) =
        stdout_result.map_err(|e| format!("reading nix-store --import stdout: {e}"))?;
    let (stderr_bytes, _stderr_truncated) =
        stderr_result.map_err(|e| format!("reading nix-store --import stderr: {e}"))?;

    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        if let Err(stdin_error) = &stdin_result {
            tracing::error!(
                stderr = %stderr_text,
                stdin_error = %stdin_error,
                "nix-store --import failed with stdin error"
            );
        }
        return Err(format!("nix-store --import failed: {stderr_text}"));
    }

    if let Err(error) = stdin_result {
        return Err(format!("writing NAR to nix-store --import failed: {error}"));
    }

    if stdout_truncated {
        return Err(format!(
            "nix-store --import stdout exceeded {max_stdout_bytes} bytes"
        ));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

/// Imports pack entries into the Nix store via `nix-store --import`.
///
/// Entries are imported sequentially; every resulting store path is vetted
/// with [`validate_imported_path`] before being included in the returned
/// list. The import stops at the first failure, so earlier entries may
/// already be in the store when an error is returned.
///
/// # Errors
///
/// Returns a reason string if spawning or waiting on `nix-store --import`
/// fails, the import times out or exits non-zero, stdin streaming fails,
/// stdout exceeds the capture cap, or an imported path fails validation.
pub async fn import_pack(entries: &[PackPath]) -> Result<Vec<String>, String> {
    tracing::info!(count = entries.len(), "importing pack entries");
    let mut paths = Vec::with_capacity(entries.len());

    for (i, entry) in entries.iter().enumerate() {
        let mut command = Command::new("nix-store");
        command.envs(aos_nix_env()).arg("--import");

        let stdout = run_import_entry(
            command,
            &entry.nar_data,
            PACK_ENTRY_IMPORT_TIMEOUT,
            PACK_IMPORT_KILL_GRACE,
            MAX_IMPORT_STDOUT_BYTES,
            MAX_IMPORT_STDERR_BYTES,
        )
        .await
        .map_err(|reason| {
            tracing::error!(entry = i, hash = %entry.hash, %reason, "pack entry import failed");
            format!("entry {i} ({}): {reason}", entry.hash)
        })?;

        for line in stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                // Validate the imported path
                if let Err(reason) = validate_imported_path(trimmed).await {
                    return Err(format!("entry {i} ({}): {reason}", entry.hash));
                }
                paths.push(trimmed.to_string());
            }
        }
    }

    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn find_bin(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    }

    fn sh_command(script: &str) -> Option<Command> {
        let shell = find_bin("sh")?;
        let mut cmd = Command::new(shell);
        cmd.args(["-c", script]);
        Some(cmd)
    }

    #[tokio::test]
    async fn import_entry_fails_closed_on_stdin_error_even_when_child_exits_zero() {
        // Exit immediately without reading stdin so writing a large payload hits BrokenPipe.
        let Some(cmd) = sh_command("exit 0") else {
            return;
        };
        let large_payload = vec![b'x'; 512 * 1024];

        let err = run_import_entry(
            cmd,
            &large_payload,
            Duration::from_secs(5),
            Duration::from_millis(50),
            MAX_IMPORT_STDOUT_BYTES,
            MAX_IMPORT_STDERR_BYTES,
        )
        .await;

        assert!(
            matches!(&err, Err(msg) if msg.contains("writing NAR to nix-store --import failed")),
            "expected fail-closed stdin error, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn import_entry_preserves_stderr_diagnostic_when_child_exits_nonzero() {
        let Some(cmd) = sh_command("printf 'corrupt NAR stream\\n' >&2; exit 1") else {
            return;
        };
        let large_payload = vec![b'x'; 512 * 1024];

        let err = run_import_entry(
            cmd,
            &large_payload,
            Duration::from_secs(5),
            Duration::from_millis(50),
            MAX_IMPORT_STDOUT_BYTES,
            MAX_IMPORT_STDERR_BYTES,
        )
        .await;

        assert!(
            matches!(&err, Err(msg) if msg.contains("corrupt NAR stream")),
            "expected child stderr diagnostic to be preserved, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn import_entry_enforces_timeout_and_bounds_stdout() {
        if let Some(sleep) = find_bin("sleep")
            && let Some(cmd) = sh_command(&format!("{} 30", sleep.display()))
        {
            let err = run_import_entry(
                cmd,
                b"payload",
                Duration::from_millis(120),
                Duration::from_millis(50),
                MAX_IMPORT_STDOUT_BYTES,
                MAX_IMPORT_STDERR_BYTES,
            )
            .await;
            assert!(
                matches!(&err, Err(msg) if msg.contains("timed out")),
                "expected timeout error, got: {err:?}"
            );
        }

        // Write more stdout than cap while consuming stdin concurrently.
        let Some(cmd) = sh_command("dd if=/dev/zero bs=1024 count=4 2>/dev/null; cat >/dev/null")
        else {
            return;
        };
        let payload = vec![b'a'; 128 * 1024];
        let err = run_import_entry(
            cmd,
            &payload,
            Duration::from_secs(5),
            Duration::from_millis(50),
            1024,
            MAX_IMPORT_STDERR_BYTES,
        )
        .await;
        assert!(
            matches!(&err, Err(msg) if msg.contains("stdout exceeded 1024 bytes")),
            "expected stdout overflow error, got: {err:?}"
        );
    }
}
