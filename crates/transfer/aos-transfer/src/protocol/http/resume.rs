//! HTTP resume validation, bounded response body reading, and file streaming helpers.

use std::path::PathBuf;

use anyhow::{Context, Result};
use futures_util::StreamExt;

use crate::types::TransferOutput;

/// Limits unsuccessful reads independently of the remote's response size.
pub(super) async fn bounded_error_body(
    response: reqwest::Response,
    maximum_bytes: Option<u64>,
) -> String {
    let limit = maximum_bytes.unwrap_or(8192).min(8192);
    aos_http::body::read_error_body_capped(response, limit).await
}

pub(super) async fn bounded_response_body(
    response: reqwest::Response,
    maximum_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    let maximum = maximum_bytes.unwrap_or(u64::MAX);
    aos_http::body::read_body_capped(response, maximum)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("response exceeds the {maximum} byte limit")
            }
            other => anyhow::Error::new(other).context("reading response body"),
        })
}

/// Returns the committed resume position for a path or replayable sink.
pub(super) async fn committed_position(output: &TransferOutput) -> Result<u64> {
    match output {
        TransferOutput::File(path) => match tokio::fs::metadata(path).await {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(error.into()),
        },
        TransferOutput::Sink(sink) => sink.position(),
        TransferOutput::Memory | TransferOutput::Callback(_) => Ok(0),
    }
}

/// Verifies that a ranged response is safe to append to a partial file.
pub(super) fn validate_resumed_response(
    response: &reqwest::Response,
    expected_start: u64,
    expected_size: Option<u64>,
    url: &str,
) -> Result<()> {
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        anyhow::bail!(
            "resume for {url} returned HTTP {}, expected 206 Partial Content",
            response.status()
        );
    }

    let content_range = response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| anyhow::anyhow!("resumed response for {url} omitted Content-Range"))?;
    let (range, total) = content_range
        .strip_prefix("bytes ")
        .and_then(|value| value.split_once('/'))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "resumed response for {url} has invalid Content-Range {content_range:?}"
            )
        })?;
    let range = range.split_once('-').ok_or_else(|| {
        anyhow::anyhow!("resumed response for {url} has invalid Content-Range {content_range:?}")
    })?;
    let actual_start = range.0.parse::<u64>().with_context(|| {
        format!("resumed response for {url} has invalid Content-Range {content_range:?}")
    })?;
    if actual_start != expected_start {
        anyhow::bail!(
            "resumed response for {url} starts at byte {actual_start}, expected {expected_start}"
        );
    }
    if let Some(expected_size) = expected_size {
        let actual_end = range.1.parse::<u64>().with_context(|| {
            format!("resumed response for {url} has invalid Content-Range {content_range:?}")
        })?;
        let actual_total = total.parse::<u64>().with_context(|| {
            format!("resumed response for {url} has invalid Content-Range {content_range:?}")
        })?;
        if actual_total != expected_size || actual_end.checked_add(1) != Some(expected_size) {
            anyhow::bail!(
                "resumed response for {url} has inconsistent Content-Range {content_range:?}"
            );
        }
    }
    Ok(())
}

/// Stream a response body to a file, creating parent directories.
///
/// If `append` is true, opens the file in append mode for resume.
/// Returns `offset + bytes_written` so resumed transfers report the
/// total file size.
pub(super) async fn stream_to_file(
    response: reqwest::Response,
    path: &PathBuf,
    append: bool,
    offset: u64,
) -> Result<u64> {
    use tokio::io::AsyncWriteExt;

    // Ensure parent directory exists.
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }

    let mut file = if append {
        tokio::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .await
            .with_context(|| format!("opening {} for append", path.display()))?
    } else {
        tokio::fs::File::create(path)
            .await
            .with_context(|| format!("creating {}", path.display()))?
    };

    let mut bytes_written: u64 = 0;
    let mut stream = response.bytes_stream();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| "reading response chunk")?;
        file.write_all(&chunk)
            .await
            .with_context(|| format!("writing to {}", path.display()))?;
        bytes_written += chunk.len() as u64;
    }

    file.flush().await?;

    Ok(offset + bytes_written)
}

/// Collect response headers into a Vec of `(name, value)` pairs.
///
/// Header values that are not valid UTF-8 are replaced with an empty
/// string.
pub(super) fn collect_headers(response: &reqwest::Response) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}
