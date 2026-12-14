//! Streaming GET execution, output sinks, speed enforcement, and hash checks.

use std::time::Instant;

use anyhow::Result;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::hash::StreamingHasher;
use crate::progress::{TransferEvent, TransferObserver};
use crate::protocol::ByteStream;
use crate::types::{HashSpec, TransferOutput, TransferRequest, TransferResult};

use super::{AttemptOutcome, TransferEngine};

/// Active output sink opened for one streaming GET attempt.
struct OpenedOutput {
    file_sink: Option<tokio::fs::File>,
    memory_sink: Option<Vec<u8>>,
}

impl TransferEngine {
    pub(super) async fn stream_attempt(
        &self,
        request: &TransferRequest,
        mut result: TransferResult,
        mut stream: ByteStream,
        observer: &dyn TransferObserver,
    ) -> Result<AttemptOutcome> {
        let url = &request.url;
        if let (Some(maximum), Some(content_length)) =
            (request.maximum_bytes, result.content_length)
        {
            let projected = result
                .bytes_transferred
                .checked_add(content_length)
                .ok_or_else(|| anyhow::anyhow!("transfer byte count overflow for {url}"))?;
            if projected > maximum {
                let err = anyhow::anyhow!("response from {url} exceeds the {maximum} byte limit");
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Ok(AttemptOutcome::Abort(err));
            }
        }

        let mut hasher = request
            .hash
            .as_ref()
            .map(|h| StreamingHasher::with_expected(h.algorithm, &h.expected));
        let mut bytes_transferred: u64 = result.bytes_transferred;
        let resumed_bytes = result.bytes_transferred;
        let total_bytes = result
            .content_length
            .and_then(|remaining| resumed_bytes.checked_add(remaining));
        let transfer_start = Instant::now();
        let mut received_this_attempt = 0_u64;

        observer.observe(TransferEvent::Started {
            url,
            total_bytes,
            resumed_bytes,
        });

        let mut opened = open_stream_output(&request.output, result.resumed, &mut hasher).await?;

        let mut stream_failure = None;
        while let Some(chunk_result) = stream.next().await {
            let chunk = match chunk_result {
                Ok(chunk) => chunk,
                Err(error) => {
                    stream_failure = Some(error);
                    break;
                }
            };
            let next_bytes = bytes_transferred
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("transfer byte count overflow for {url}"))?;
            if let Some(maximum) = request.maximum_bytes
                && next_bytes > maximum
            {
                let err = anyhow::anyhow!("response from {url} exceeds the {maximum} byte limit");
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Ok(AttemptOutcome::Abort(err));
            }

            if let Some(ref mut h) = hasher {
                h.update(&chunk);
            }

            write_stream_chunk(&request.output, &mut opened, &chunk).await?;

            bytes_transferred = next_bytes;
            received_this_attempt = received_this_attempt
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("transfer byte count overflow for {url}"))?;
            observer.observe(TransferEvent::Progress {
                url,
                transferred_bytes: bytes_transferred,
                total_bytes,
            });

            if let Err(err) = self.check_min_speed(url, transfer_start, received_this_attempt) {
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Ok(AttemptOutcome::Abort(err));
            }
        }

        if stream_failure.is_none()
            && request
                .expected_size
                .is_some_and(|expected| bytes_transferred != expected)
        {
            let expected = request.expected_size.unwrap_or_default();
            stream_failure = Some(anyhow::anyhow!(
                "response from {url} ended at {bytes_transferred} bytes, expected {expected}"
            ));
        }

        if let Some(error) = stream_failure {
            if matches!(request.output, TransferOutput::Callback(_)) {
                observer.observe(TransferEvent::Failed { url, error: &error });
                return Ok(AttemptOutcome::Abort(error.context(
                    "streaming callback transfers cannot be replayed after a partial response",
                )));
            }
            return Ok(AttemptOutcome::Retry(error));
        }

        if let TransferOutput::Sink(ref sink) = request.output {
            sink.flush()?;
        }
        if let Some(ref mut f) = opened.file_sink {
            f.flush().await?;
        }

        if let Some(hasher) = hasher
            && let Err(err) =
                verify_stream_hash(url, request.hash.as_ref(), hasher, &mut result, observer)
        {
            return Ok(AttemptOutcome::Abort(err));
        }

        result.bytes_transferred = bytes_transferred;
        result.body = opened.memory_sink;

        observer.observe(TransferEvent::Completed {
            url,
            transferred_bytes: bytes_transferred,
        });
        Ok(AttemptOutcome::Completed(result))
    }

    fn check_min_speed(
        &self,
        url: &str,
        transfer_start: Instant,
        received_this_attempt: u64,
    ) -> Result<()> {
        let Some(min_speed) = self.min_speed else {
            return Ok(());
        };
        let elapsed = transfer_start.elapsed();
        if elapsed > self.min_speed_duration {
            let elapsed_nanos = elapsed.as_nanos().max(1);
            let speed =
                u128::from(received_this_attempt).saturating_mul(1_000_000_000) / elapsed_nanos;
            if speed < u128::from(min_speed) {
                anyhow::bail!(
                    "transfer speed {} B/s below minimum {} B/s for {}",
                    speed,
                    min_speed,
                    url
                );
            }
        }
        Ok(())
    }
}

async fn open_stream_output(
    output: &TransferOutput,
    resumed: bool,
    hasher: &mut Option<StreamingHasher>,
) -> Result<OpenedOutput> {
    let mut file_sink = None;
    let mut memory_sink = None;

    match output {
        TransferOutput::File(path) => {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if resumed && let Some(prefix_hasher) = hasher.as_mut() {
                hash_file_prefix(path, prefix_hasher).await?;
            }
            let file = if resumed {
                tokio::fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .await?
            } else {
                tokio::fs::File::create(path).await?
            };
            file_sink = Some(file);
        }
        TransferOutput::Memory => {
            memory_sink = Some(Vec::new());
        }
        TransferOutput::Callback(_) | TransferOutput::Sink(_) => {}
    }

    Ok(OpenedOutput {
        file_sink,
        memory_sink,
    })
}

async fn write_stream_chunk(
    output: &TransferOutput,
    opened: &mut OpenedOutput,
    chunk: &[u8],
) -> Result<()> {
    if let Some(ref mut f) = opened.file_sink {
        f.write_all(chunk).await?;
    } else if let Some(ref mut buf) = opened.memory_sink {
        buf.extend_from_slice(chunk);
    } else if let TransferOutput::Callback(cb) = output {
        cb(chunk)?;
    } else if let TransferOutput::Sink(sink) = output {
        sink.write(chunk)?;
    }
    Ok(())
}

fn verify_stream_hash(
    url: &str,
    hash_spec: Option<&HashSpec>,
    hasher: StreamingHasher,
    result: &mut TransferResult,
    observer: &dyn TransferObserver,
) -> Result<()> {
    observer.observe(TransferEvent::Verifying { url });
    let hash_result = hasher.finalize();
    result.hash = Some(hash_result.hex.clone());

    if let Some(false) = hash_result.matched {
        let err = anyhow::anyhow!(
            "hash mismatch for {}: expected {}, got {}",
            url,
            hash_spec.map(|h| h.expected.as_str()).unwrap_or("?"),
            hash_result.hex
        );
        observer.observe(TransferEvent::Failed { url, error: &err });
        return Err(err);
    }
    Ok(())
}

/// Adds a validated partial file's existing bytes to whole-object hashing.
async fn hash_file_prefix(path: &std::path::Path, hasher: &mut StreamingHasher) -> Result<()> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        hasher.update(&buffer[..read]);
    }
}
