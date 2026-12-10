//! Chunked synchronous SFTP file read, write, stat, delete, and channel-bridge I/O.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use bytes::Bytes;
use ssh2::Session;

use crate::types::TransferSink;

use super::{SFTP_CHUNK_SIZE, atomic};

/// Read a remote file in chunks and write to a local file.
pub(super) fn read_to_file(
    session: &Mutex<Session>,
    remote_path: &str,
    local_path: &Path,
) -> Result<u64> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;
    let mut remote_file = sftp
        .open(Path::new(remote_path))
        .with_context(|| format!("opening {remote_path}"))?;

    if let Some(parent) = local_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }

    let mut local_file = std::fs::File::create(local_path)
        .with_context(|| format!("creating {}", local_path.display()))?;

    let mut bytes_written: u64 = 0;
    let mut buf = vec![0u8; SFTP_CHUNK_SIZE];

    loop {
        let n = remote_file
            .read(&mut buf)
            .with_context(|| format!("reading {remote_path}"))?;
        if n == 0 {
            break;
        }
        local_file
            .write_all(&buf[..n])
            .with_context(|| format!("writing {}", local_path.display()))?;
        bytes_written += n as u64;
    }

    local_file.flush()?;
    Ok(bytes_written)
}

/// Read a remote file in chunks into memory.
pub(super) fn read_to_memory(session: &Mutex<Session>, path: &str) -> Result<Vec<u8>> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;
    let mut file = sftp
        .open(Path::new(path))
        .with_context(|| format!("opening {path}"))?;

    let mut buf = Vec::new();
    let mut chunk = vec![0u8; SFTP_CHUNK_SIZE];

    loop {
        let n = file
            .read(&mut chunk)
            .with_context(|| format!("reading {path}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    Ok(buf)
}

/// Write data from a local file to a remote path in chunks, replacing
/// the destination atomically.
pub(super) fn write_from_file(
    session: &Mutex<Session>,
    remote_path: &str,
    local_path: &Path,
) -> Result<u64> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;

    let mut local_file = std::fs::File::open(local_path)
        .with_context(|| format!("opening {}", local_path.display()))?;

    atomic::write_atomically(&sftp, remote_path, &mut local_file)
}

/// Write byte data to a remote path in chunks, replacing the
/// destination atomically.
pub(super) fn write_bytes(session: &Mutex<Session>, path: &str, data: &[u8]) -> Result<()> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;

    let mut source = data;
    atomic::write_atomically(&sftp, path, &mut source)?;
    Ok(())
}

/// Stat a remote path, returning its size, or `None` if it does
/// not exist (any stat error is treated as not-found).
pub(super) fn stat(session: &Mutex<Session>, path: &str) -> Result<Option<u64>> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;
    match sftp.stat(Path::new(path)) {
        Ok(stat) => Ok(Some(stat.size.unwrap_or(0))),
        Err(_) => Ok(None),
    }
}

/// Unlink a remote file.
pub(super) fn delete(session: &Mutex<Session>, path: &str) -> Result<()> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;
    sftp.unlink(Path::new(path))
        .with_context(|| format!("deleting {path}"))?;
    Ok(())
}

/// Stream a remote file in 32 KiB chunks directly into a [`TransferSink`].
pub(super) fn read_to_sink(
    session: &Mutex<Session>,
    path: &str,
    sink: &dyn TransferSink,
) -> Result<u64> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;
    let mut file = sftp
        .open(Path::new(path))
        .with_context(|| format!("opening {path}"))?;

    let mut bytes_read: u64 = 0;
    let mut buf = vec![0u8; SFTP_CHUNK_SIZE];

    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading {path}"))?;
        if n == 0 {
            break;
        }
        sink.write(&buf[..n])?;
        bytes_read += n as u64;
    }

    sink.flush()?;
    Ok(bytes_read)
}

/// Read chunks from SFTP and send them through a bounded Tokio channel.
///
/// Runs on a blocking thread with backpressure; stops early (without error)
/// if the receiving end of the channel is dropped.
pub(super) fn read_to_channel(
    session: &Mutex<Session>,
    path: &str,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes>>,
) -> Result<u64> {
    let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
    let sftp = session.sftp().context("opening SFTP channel")?;
    let mut file = sftp
        .open(Path::new(path))
        .with_context(|| format!("opening {path}"))?;

    let mut bytes_read: u64 = 0;
    let mut buf = vec![0u8; SFTP_CHUNK_SIZE];

    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading {path}"))?;
        if n == 0 {
            break;
        }
        bytes_read += n as u64;
        if tx
            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
            .is_err()
        {
            break; // Receiver dropped.
        }
    }

    Ok(bytes_read)
}
