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

use std::io::{BufWriter, Read, Write};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use aos_nar::export::ExportTrailer;
use aos_nix::{NixCli, aos_nix_env};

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
    let output = Command::new("nix-store")
        .envs(aos_nix_env())
        .args(["--export", store_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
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

    // Spawn nix-store --import and pipe the export data.
    let mut child = std::process::Command::new("nix-store")
        .envs(aos_nix_env())
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning nix-store --import")?;

    {
        let stdin = child
            .stdin
            .as_mut()
            .context("no stdin for nix-store --import")?;
        let capacity = buffer_size.filter(|size| *size > 0).unwrap_or(256 * 1024);
        let mut writer = BufWriter::with_capacity(capacity, stdin);
        // Write NAR data.
        writer
            .write_all(&nar_data)
            .context("writing NAR to import")?;
        // Write export trailer.
        trailer
            .write_to(&mut writer)
            .context("writing export trailer")?;
        writer.flush().context("flushing nix-store --import")?;
    }

    let output = child
        .wait_with_output()
        .context("waiting for nix-store --import")?;
    if !output.status.success() {
        anyhow::bail!("nix-store --import failed for {store_path}");
    }

    let text = String::from_utf8(output.stdout).context("invalid utf-8 from import")?;
    Ok(text
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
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
    match compression {
        "zstd" => {
            let decoder = zstd::Decoder::new(data).context("opening zstd NAR decoder")?;
            read_to_end_bounded(decoder, max_bytes)
        }
        "xz" => {
            // Enable CONCATENATED so multi-stream .nar.xz archives match
            // `xz -d -c`, while bounding liblzma's dictionary memory.
            let stream = xz2::stream::Stream::new_stream_decoder(
                MAX_XZ_DECODER_MEMORY_BYTES,
                xz2::stream::CONCATENATED,
            )
            .context("opening bounded xz NAR decoder")?;
            let decoder = xz2::read::XzDecoder::new_stream(data, stream);
            read_to_end_bounded(decoder, max_bytes)
        }
        "none" | "" => {
            if data.len() > max_bytes {
                anyhow::bail!("NAR exceeds the {max_bytes}-byte decompression limit");
            }
            Ok(data.to_vec())
        }
        other => anyhow::bail!("unsupported decompression: {other}"),
    }
}

fn read_to_end_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>> {
    aos_core::io::read_bounded(reader, max_bytes).map_err(|error| match error {
        aos_core::io::BoundedReadError::ExceedsLimit { limit } => {
            anyhow::anyhow!("decompressed NAR exceeds the {limit}-byte decompression limit")
        }
        aos_core::io::BoundedReadError::Io(source) => {
            anyhow::Error::new(source).context("decompressing NAR")
        }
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
        let payload: Vec<u8> = (0..200_000_usize).map(|index| (index % 251) as u8).collect();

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
}
