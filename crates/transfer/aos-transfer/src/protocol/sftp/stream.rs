//! Async Tokio dispatch wrappers for SFTP GET, PUT, HEAD, DELETE, and streaming.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use bytes::Bytes;
use ssh2::Session;

use crate::protocol::ByteStream;
use crate::types::{TransferBody, TransferOutput, TransferRequest, TransferResult};

use super::{SFTP_STREAM_CHANNEL_CAPACITY, io};

pub(super) async fn execute_get(
    session: Arc<Mutex<Session>>,
    remote_path: String,
    output: &TransferOutput,
) -> Result<TransferResult> {
    match output {
        TransferOutput::File(file_path) => {
            let lpath = file_path.clone();
            let bytes_transferred = tokio::task::spawn_blocking(move || {
                io::read_to_file(&session, &remote_path, &lpath)
            })
            .await
            .context("SFTP read task panicked")??;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred,
                content_length: Some(bytes_transferred),
                body: None,
                hash: None,
                resumed: false,
            })
        }
        TransferOutput::Memory => {
            let data =
                tokio::task::spawn_blocking(move || io::read_to_memory(&session, &remote_path))
                    .await
                    .context("SFTP read task panicked")??;

            let bytes_transferred = data.len() as u64;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred,
                content_length: Some(bytes_transferred),
                body: Some(data),
                hash: None,
                resumed: false,
            })
        }
        TransferOutput::Callback(cb) => {
            let (tx, mut rx) =
                tokio::sync::mpsc::channel::<Result<Bytes>>(SFTP_STREAM_CHANNEL_CAPACITY);

            let reader = tokio::task::spawn_blocking(move || {
                if let Err(err) = io::read_to_channel(&session, &remote_path, &tx) {
                    let _ = tx.blocking_send(Err(err));
                }
            });

            let mut bytes_transferred: u64 = 0;
            while let Some(chunk) = rx.recv().await {
                let chunk = chunk?;
                cb(&chunk)?;
                bytes_transferred += chunk.len() as u64;
            }
            reader.await.context("SFTP read task panicked")?;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred,
                content_length: Some(bytes_transferred),
                body: None,
                hash: None,
                resumed: false,
            })
        }
        TransferOutput::Sink(sink) => {
            let sink_clone = Arc::clone(sink);
            let bytes_transferred = tokio::task::spawn_blocking(move || {
                io::read_to_sink(&session, &remote_path, sink_clone.as_ref())
            })
            .await
            .context("SFTP read task panicked")??;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred,
                content_length: Some(bytes_transferred),
                body: None,
                hash: None,
                resumed: false,
            })
        }
    }
}

pub(super) async fn execute_put(
    session: Arc<Mutex<Session>>,
    remote_path: String,
    request: &TransferRequest,
) -> Result<TransferResult> {
    match &request.body {
        Some(TransferBody::File(path)) => {
            let lpath = path.clone();
            let bytes_written = tokio::task::spawn_blocking(move || {
                io::write_from_file(&session, &remote_path, &lpath)
            })
            .await
            .context("SFTP write task panicked")??;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred: bytes_written,
                content_length: Some(bytes_written),
                body: None,
                hash: None,
                resumed: false,
            })
        }
        Some(TransferBody::Bytes(data)) => {
            let data_len = data.len() as u64;
            let data = data.clone();
            tokio::task::spawn_blocking(move || io::write_bytes(&session, &remote_path, &data))
                .await
                .context("SFTP write task panicked")??;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred: data_len,
                content_length: Some(data_len),
                body: None,
                hash: None,
                resumed: false,
            })
        }
        Some(TransferBody::Stream(_)) => {
            anyhow::bail!(
                "stream body not supported for SFTP; use TransferBody::File or TransferBody::Bytes"
            );
        }
        None => {
            tokio::task::spawn_blocking(move || io::write_bytes(&session, &remote_path, &[]))
                .await
                .context("SFTP write task panicked")??;

            Ok(TransferResult {
                status: 200,
                headers: Vec::new(),
                bytes_transferred: 0,
                content_length: Some(0),
                body: None,
                hash: None,
                resumed: false,
            })
        }
    }
}

pub(super) async fn execute_head(
    session: Arc<Mutex<Session>>,
    remote_path: String,
) -> Result<TransferResult> {
    let size = tokio::task::spawn_blocking(move || io::stat(&session, &remote_path))
        .await
        .context("SFTP stat task panicked")??;

    match size {
        Some(s) => Ok(TransferResult {
            status: 200,
            headers: Vec::new(),
            bytes_transferred: 0,
            content_length: Some(s),
            body: None,
            hash: None,
            resumed: false,
        }),
        None => Ok(TransferResult {
            status: 404,
            headers: Vec::new(),
            bytes_transferred: 0,
            content_length: None,
            body: None,
            hash: None,
            resumed: false,
        }),
    }
}

pub(super) async fn execute_delete(
    session: Arc<Mutex<Session>>,
    remote_path: String,
) -> Result<TransferResult> {
    tokio::task::spawn_blocking(move || io::delete(&session, &remote_path))
        .await
        .context("SFTP delete task panicked")??;

    Ok(TransferResult {
        status: 204,
        headers: Vec::new(),
        bytes_transferred: 0,
        content_length: None,
        body: None,
        hash: None,
        resumed: false,
    })
}

pub(super) async fn stream_get(
    session: Arc<Mutex<Session>>,
    remote_path: String,
) -> Result<(TransferResult, ByteStream)> {
    // Get file size for content_length.
    let session_stat = Arc::clone(&session);
    let stat_path = remote_path.clone();
    let size = tokio::task::spawn_blocking(move || io::stat(&session_stat, &stat_path))
        .await
        .context("SFTP stat task panicked")??;

    let result = TransferResult {
        status: 200,
        headers: Vec::new(),
        bytes_transferred: 0,
        content_length: size,
        body: None,
        hash: None,
        resumed: false,
    };

    // Stream SFTP chunks through a bounded async channel so slow consumers
    // apply backpressure without blocking Tokio worker threads.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(SFTP_STREAM_CHANNEL_CAPACITY);

    tokio::task::spawn_blocking(move || {
        if let Err(err) = io::read_to_channel(&session, &remote_path, &tx) {
            let _ = tx.blocking_send(Err(err));
        }
    });

    let stream: ByteStream = Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }));

    Ok((result, stream))
}
