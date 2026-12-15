//! NAR (de)compression and Nix store import/export pipelines.
//!
//! These helpers shell out to `nix-store` (`--dump`, `--export`,
//! `--import`) and to external compressors on the streaming push path,
//! while [`decompress_nar`] decodes `zstd` and `xz` streams in-process
//! with explicit output and decoder-memory bounds.
//!
//! Two wire formats are involved:
//!
//! - **Bare NAR** (possibly compressed) — what binary caches store and
//!   serve under `nar/...` URLs.
//! - **Export format** — raw NAR followed by a Nix export trailer
//!   (path, references, deriver); the only format `nix-store --import`
//!   accepts. [`streaming_export`] produces it directly via
//!   `nix-store --export`; [`streaming_import_with_buffer_size`] reconstructs it from a
//!   downloaded NAR plus narinfo metadata.

mod spool;

pub use spool::{CompressedSpool, streaming_compress_to_file};

use std::io::{BufWriter, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use aos_core::io::read_bounded_draining;
use aos_nar::export::ExportTrailer;
use aos_nix::{NixCli, aos_nix_env};
use aos_proc::ProcessGroupGuard;

/// Maximum wall-clock time permitted for a single `nix-store --import` invocation.
const NIX_IMPORT_TIMEOUT: Duration = Duration::from_secs(300);

/// Grace period between `SIGTERM` and `SIGKILL` when `nix-store --import` times out.
const NIX_IMPORT_KILL_GRACE: Duration = Duration::from_secs(5);

/// Polling interval while waiting for `nix-store --import` within its deadline.
const NIX_IMPORT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Maximum stdout bytes captured from `nix-store --import` (64 KiB).
const MAX_IMPORT_STDOUT_BYTES: usize = 64 * 1024;

/// Maximum stderr bytes retained from `nix-store --import` for diagnostics (256 KiB).
const MAX_IMPORT_STDERR_BYTES: usize = 256 * 1024;

/// Default stdin pipe write buffer size when no explicit buffer size is configured.
const DEFAULT_IMPORT_BUFFER_BYTES: usize = 256 * 1024;

/// Runs `nix-store --export <path>` and collects the resulting
/// export-format stream (raw NAR + Nix export trailer, uncompressed).
///
/// The server's pack-import path pipes each `PackPath.nar_data` directly
/// into `nix-store --import`, which only accepts this format — not bare
/// NAR and not compressed NAR. The pull side has the inverse glue in
/// [`streaming_import_with_buffer_size`] below (decompress, then append `ExportTrailer`);
/// this is the simpler forward equivalent that delegates the trailer
/// construction to Nix itself.
///
/// # Errors
///
/// Returns an error if `nix-store` cannot be spawned or exits with a
/// non-zero status (e.g. the path is not valid in the local store).
pub fn streaming_export(store_path: &str) -> Result<Vec<u8>> {
    let mut cmd = Command::new("nix-store");
    cmd.envs(aos_nix_env()).args(["--export", store_path]);

    let limits = aos_proc::CommandLimits::new()
        .max_stdout_bytes(MAX_DECOMPRESSED_NAR_BYTES)
        .max_stderr_bytes(256 * 1024)
        .stdout_policy(aos_proc::CapturePolicy::Reject)
        .stderr_policy(aos_proc::CapturePolicy::Truncate);

    let output = aos_proc::run_bounded(cmd, &limits)
        .with_context(|| format!("nix-store --export {store_path}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nix-store --export failed for {store_path}: {stderr}");
    }

    Ok(output.stdout)
}

/// Dumps a store path as a NAR and compresses it in a streaming pipeline:
/// `nix-store --dump <path> | <compressor>`.
///
/// The uncompressed NAR is never fully buffered in RAM — it streams through
/// the compressor subprocess. Only the compressed output is collected.
///
/// `algorithm` must be `"zstd"`, `"xz"`, or `"none"`; `level` is passed
/// to the compressor as `-<level>` (ignored for `"none"`). The `zstd`
/// and `xz` binaries must be on `PATH`.
///
/// # Errors
///
/// Returns an error if `algorithm` is unrecognised, if a subprocess
/// cannot be spawned, or if the dump or compressor exits with a non-zero
/// status.
pub fn streaming_compress(store_path: &str, algorithm: &str, level: i32) -> Result<Vec<u8>> {
    let compression = aos_nix::NarDumpCompression::from_algorithm(algorithm, level)?;
    aos_nix::NarDumpPipeline::new(store_path).dump_compressed(compression)
}

/// Imports a downloaded NAR into the local store:
/// decompress -> append export trailer -> pipe to `nix-store --import`.
///
/// Decompresses a NAR and streams it into `nix-store --import` with an optional
/// pipe write buffer size.
///
/// The decompressed NAR streams through the export trailer builder into the
/// import process. Only the compressed data (already downloaded) is in RAM.
///
/// `references` and `deriver` come from the narinfo and may be either
/// basenames or full store paths; bare basenames are prefixed with
/// `/nix/store/` before being written into the export trailer. Returns
/// the store paths reported by `nix-store --import` on stdout (normally
/// the single imported path).
///
/// # Errors
///
/// Returns an error if decompression, spawning `nix-store --import`, writing
/// the export stream, or the import itself fails.
pub fn streaming_import_with_buffer_size(
    _nix: &NixCli,
    compressed_nar: &[u8],
    compression: &str,
    store_path: &str,
    references: &[String],
    deriver: Option<&str>,
    buffer_size: Option<usize>,
) -> Result<Vec<String>> {
    // Decompress NAR.
    let nar_data = decompress_nar(compressed_nar, compression)?;

    // Resolve references to full store paths.
    let full_refs: Vec<String> = references
        .iter()
        .map(|r| {
            if r.starts_with("/nix/store/") {
                r.clone()
            } else {
                format!("/nix/store/{r}")
            }
        })
        .collect();

    let full_deriver = deriver.map(|d| {
        if d.starts_with("/nix/store/") {
            d.to_string()
        } else {
            format!("/nix/store/{d}")
        }
    });

    // Build export format: NAR + trailer.
    let trailer = ExportTrailer::new(store_path, full_refs, full_deriver);

    let mut command = std::process::Command::new("nix-store");
    command.envs(aos_nix_env()).arg("--import");

    run_streaming_import(
        command,
        store_path,
        &nar_data,
        &trailer,
        ImportRunOptions {
            buffer_size,
            timeout: NIX_IMPORT_TIMEOUT,
            kill_grace: NIX_IMPORT_KILL_GRACE,
            max_stdout_bytes: MAX_IMPORT_STDOUT_BYTES,
            max_stderr_bytes: MAX_IMPORT_STDERR_BYTES,
        },
    )
}

/// Execution bounds for [`run_streaming_import`].
struct ImportRunOptions {
    buffer_size: Option<usize>,
    timeout: Duration,
    kill_grace: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
}

/// Streams `nar_data` and `trailer` into an import subprocess while concurrently
/// draining bounded stdout and stderr pipes under a wall-clock deadline.
///
/// Running the stdin writer and both pipe readers concurrently inside
/// [`thread::scope`] avoids pipe deadlocks when the child writes diagnostics or
/// progress before consuming all of stdin, and avoids cloning `nar_data`.
fn run_streaming_import(
    mut command: Command,
    store_path: &str,
    nar_data: &[u8],
    trailer: &ExportTrailer,
    opts: ImportRunOptions,
) -> Result<Vec<String>> {
    if opts.timeout.is_zero() {
        anyhow::bail!(
            "nix-store --import timed out for {store_path} after {:?}",
            opts.timeout
        );
    }
    let deadline = Instant::now()
        .checked_add(opts.timeout)
        .context("nix-store --import deadline arithmetic overflowed")?;

    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut guard =
        ProcessGroupGuard::spawn(&mut command).context("spawning nix-store --import")?;
    let stdin = guard
        .take_stdin()
        .context("no stdin for nix-store --import")?;
    let mut stdout = guard
        .take_stdout()
        .context("no stdout for nix-store --import")?;
    let mut stderr = guard
        .take_stderr()
        .context("no stderr for nix-store --import")?;

    let capacity = opts
        .buffer_size
        .filter(|size| *size > 0)
        .unwrap_or(DEFAULT_IMPORT_BUFFER_BYTES);

    thread::scope(|scope| {
        let stdin_writer = scope.spawn(move || -> Result<()> {
            let mut writer = BufWriter::with_capacity(capacity, stdin);
            writer
                .write_all(nar_data)
                .context("writing NAR to import")?;
            trailer
                .write_to(&mut writer)
                .context("writing export trailer")?;
            writer.flush().context("flushing nix-store --import")?;
            Ok(())
        });

        let max_stdout = opts.max_stdout_bytes;
        let max_stderr = opts.max_stderr_bytes;
        let stdout_reader = scope.spawn(move || read_bounded_draining(&mut stdout, max_stdout));
        let stderr_reader = scope.spawn(move || read_bounded_draining(&mut stderr, max_stderr));

        let status = loop {
            match guard.try_wait().context("waiting for nix-store --import")? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = guard.terminate(opts.kill_grace);
                    let _ = stdin_writer.join();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    anyhow::bail!(
                        "nix-store --import timed out for {store_path} after {:?}",
                        opts.timeout
                    );
                }
                None => thread::sleep(NIX_IMPORT_POLL_INTERVAL),
            }
        };

        let stdin_result = stdin_writer
            .join()
            .map_err(|_| anyhow::anyhow!("nix-store --import stdin worker panicked"))?;
        let (stdout_bytes, stdout_truncated) = stdout_reader
            .join()
            .map_err(|_| anyhow::anyhow!("nix-store --import stdout worker panicked"))?
            .context("reading nix-store --import stdout")?;
        let (stderr_bytes, _stderr_truncated) = stderr_reader
            .join()
            .map_err(|_| anyhow::anyhow!("nix-store --import stderr worker panicked"))?
            .context("reading nix-store --import stderr")?;

        if !status.success() {
            let diagnostic =
                aos_proc::format_exit_error("nix-store --import", status, &stderr_bytes, 1024);
            anyhow::bail!("{diagnostic} (for {store_path})");
        }

        stdin_result?;

        if stdout_truncated {
            anyhow::bail!(
                "nix-store --import stdout exceeded {} bytes for {store_path}",
                opts.max_stdout_bytes
            );
        }

        let text = String::from_utf8(stdout_bytes).context("invalid utf-8 from import")?;
        Ok(text
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect())
    })
}

/// Maximum decompressed NAR payload buffered in memory by [`decompress_nar`].
///
/// Matches the repository-wide 2 GiB NAR ceiling so a crafted compressed
/// stream cannot exhaust host memory during in-memory decompression.
const MAX_DECOMPRESSED_NAR_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Maximum dictionary memory permitted for in-process `xz` decoding.
const MAX_XZ_DECODER_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Decompresses NAR data according to the narinfo `Compression` field.
///
/// `compression` may be `"zstd"` or `"xz"` (both decoded in-process with
/// streaming byte limits), or `"none"` / `""` (copied as-is up to the same
/// byte limit). Output is capped at 2 GiB to prevent decompression bombs
/// from exhausting host memory.
///
/// # Errors
///
/// Returns an error if `compression` is unrecognised, if the compressed data
/// is invalid for the named codec, if an `xz` stream exceeds the decoder
/// memory limit, or if the decompressed payload exceeds the 2 GiB limit.
pub fn decompress_nar(data: &[u8], compression: &str) -> Result<Vec<u8>> {
    decompress_nar_bounded(data, compression, MAX_DECOMPRESSED_NAR_BYTES)
}

fn decompress_nar_bounded(data: &[u8], compression: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let codec = aos_archive::Codec::from_nar_compression(compression)
        .map_err(|_| anyhow::anyhow!("unsupported decompression: {compression}"))?;
    let limits = aos_archive::DecodeLimits::new(max_bytes as u64)
        .with_max_memory(MAX_XZ_DECODER_MEMORY_BYTES);
    aos_archive::decompress_to_vec(data, codec, limits).map_err(|error| match error {
        aos_archive::ArchiveError::ExceedsOutputLimit { limit } => {
            anyhow::anyhow!("decompressed NAR exceeds the {limit}-byte decompression limit")
        }
        other => anyhow::Error::new(other).context("decompressing NAR"),
    })
}

/// Returns the value to write into the narinfo `Compression` field for a
/// compression algorithm. Unknown algorithms map to `"none"`.
pub fn compression_name(algorithm: &str) -> &str {
    match algorithm {
        "zstd" => "zstd",
        "xz" => "xz",
        "none" => "none",
        _ => "none",
    }
}

/// Returns the file extension for a compressed NAR (e.g. `nar.zst` for
/// zstd). Unknown algorithms map to the bare `nar` extension.
pub fn compression_ext(algorithm: &str) -> &str {
    match algorithm {
        "zstd" => "nar.zst",
        "xz" => "nar.xz",
        "none" => "nar",
        _ => "nar",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compress_zstd(data: &[u8]) -> Vec<u8> {
        let mut encoder = zstd::Encoder::new(Vec::new(), 1).expect("zstd encoder");
        encoder.write_all(data).expect("zstd write");
        encoder.finish().expect("zstd finish")
    }

    fn compress_xz(data: &[u8]) -> Vec<u8> {
        let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
        encoder.write_all(data).expect("xz write");
        encoder.finish().expect("xz finish")
    }

    #[test]
    fn decompress_nar_round_trips_zstd_and_xz_larger_than_pipe_buffer() {
        // Larger than a typical 64 KiB OS pipe buffer so an unpiped subprocess
        // implementation would have deadlocked.
        let payload: Vec<u8> = (0..200_000_usize)
            .map(|index| (index % 251) as u8)
            .collect();

        let zstd_compressed = compress_zstd(&payload);
        assert_eq!(
            decompress_nar(&zstd_compressed, "zstd").expect("zstd round-trip"),
            payload
        );

        let xz_compressed = compress_xz(&payload);
        assert_eq!(
            decompress_nar(&xz_compressed, "xz").expect("xz round-trip"),
            payload
        );
    }

    #[test]
    fn decompress_nar_handles_concatenated_xz_streams() {
        let mut combined = compress_xz(b"first-part-");
        combined.extend_from_slice(&compress_xz(b"second-part"));

        let decoded = decompress_nar(&combined, "xz").expect("concatenated xz");
        assert_eq!(decoded, b"first-part-second-part");
    }

    #[test]
    fn decompress_nar_bounded_enforces_exact_limit_for_zstd_xz_and_none() {
        let payload = vec![b'a'; 1024];
        let zstd_compressed = compress_zstd(&payload);
        let xz_compressed = compress_xz(&payload);

        // Exact limit succeeds for every codec.
        assert_eq!(
            decompress_nar_bounded(&zstd_compressed, "zstd", payload.len()).expect("zstd at cap"),
            payload
        );
        assert_eq!(
            decompress_nar_bounded(&xz_compressed, "xz", payload.len()).expect("xz at cap"),
            payload
        );
        assert_eq!(
            decompress_nar_bounded(&payload, "none", payload.len()).expect("none at cap"),
            payload
        );
        assert_eq!(
            decompress_nar_bounded(&payload, "", payload.len()).expect("empty at cap"),
            payload
        );

        // One byte over the limit is rejected for every codec.
        let over_cap = payload.len() - 1;
        assert!(decompress_nar_bounded(&zstd_compressed, "zstd", over_cap).is_err());
        assert!(decompress_nar_bounded(&xz_compressed, "xz", over_cap).is_err());
        assert!(decompress_nar_bounded(&payload, "none", over_cap).is_err());
        assert!(decompress_nar_bounded(&payload, "", over_cap).is_err());
    }

    #[test]
    fn decompress_nar_rejects_corrupt_and_unsupported_inputs() {
        assert!(decompress_nar(b"not valid zstd", "zstd").is_err());
        assert!(decompress_nar(b"not valid xz", "xz").is_err());
        assert!(decompress_nar(b"raw", "lz4").is_err());
    }

    fn find_bin(name: &str) -> Option<std::path::PathBuf> {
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

    #[test]
    fn streaming_import_avoids_pipe_deadlock_with_large_stdin_and_stderr() {
        // Child emits >128 KiB of stderr BEFORE consuming >256 KiB of stdin.
        // A sequential write-then-wait implementation deadlocks on pipe buffers.
        let Some(cmd) = sh_command(
            "dd if=/dev/zero bs=1024 count=160 2>/dev/null >&2; cat >/dev/null; printf '/nix/store/demo\\n'",
        ) else {
            return;
        };
        let nar = vec![b'n'; 300 * 1024];
        let trailer = ExportTrailer::new("/nix/store/demo", vec![], None);

        let paths = run_streaming_import(
            cmd,
            "/nix/store/demo",
            &nar,
            &trailer,
            ImportRunOptions {
                buffer_size: Some(64 * 1024),
                timeout: Duration::from_secs(10),
                kill_grace: Duration::from_millis(50),
                max_stdout_bytes: MAX_IMPORT_STDOUT_BYTES,
                max_stderr_bytes: 4096,
            },
        );
        assert!(paths.is_ok(), "unexpected error: {paths:?}");
        if let Ok(imported) = paths {
            assert_eq!(imported, vec!["/nix/store/demo".to_string()]);
        }
    }

    #[test]
    fn streaming_import_enforces_timeout_and_captures_stderr_on_failure() {
        let trailer = ExportTrailer::new("/nix/store/demo", vec![], None);

        if let Some(sleep) = find_bin("sleep")
            && let Some(cmd) = sh_command(&format!("{} 30", sleep.display()))
        {
            let err = run_streaming_import(
                cmd,
                "/nix/store/demo",
                b"payload",
                &trailer,
                ImportRunOptions {
                    buffer_size: None,
                    timeout: Duration::from_millis(120),
                    kill_grace: Duration::from_millis(50),
                    max_stdout_bytes: MAX_IMPORT_STDOUT_BYTES,
                    max_stderr_bytes: MAX_IMPORT_STDERR_BYTES,
                },
            );
            assert!(
                matches!(&err, Err(e) if e.to_string().contains("timed out")),
                "expected timeout error, got: {err:?}"
            );
        }

        if let Some(cmd) = sh_command("printf 'bad archive header\\n' >&2; exit 1") {
            let err = run_streaming_import(
                cmd,
                "/nix/store/demo",
                &vec![b'z'; 256 * 1024],
                &trailer,
                ImportRunOptions {
                    buffer_size: None,
                    timeout: Duration::from_secs(5),
                    kill_grace: Duration::from_millis(50),
                    max_stdout_bytes: MAX_IMPORT_STDOUT_BYTES,
                    max_stderr_bytes: MAX_IMPORT_STDERR_BYTES,
                },
            );
            assert!(
                matches!(&err, Err(e) if e.to_string().contains("bad archive header")),
                "expected stderr diagnostic, got: {err:?}"
            );
        }
    }
}
