//! Length-framed stdin/stdout wire protocol for external signer exchanges.

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::signing::exchange::{
    BATCH_REQUEST_DOMAIN as SIGNER_BATCH_REQUEST_DOMAIN,
    BATCH_RESPONSE_DOMAIN as SIGNER_BATCH_RESPONSE_DOMAIN,
    MAX_RESPONSE_BYTES as MAX_SIGNER_RESPONSE_BYTES, REQUEST_DOMAIN as SIGNER_EXCHANGE_DOMAIN,
    RESPONSE_DOMAIN as SIGNER_RESPONSE_DOMAIN,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};

pub(super) const MAX_SIGNER_DIAGNOSTIC_BYTES: u64 = 64 * 1024;

pub(super) async fn write_single_exchange(
    mut writer: impl tokio::io::AsyncWrite + Unpin,
    request: &[u8],
    payload: &[u8],
) -> Result<()> {
    writer.write_all(SIGNER_EXCHANGE_DOMAIN).await?;
    writer
        .write_all(&u64::try_from(request.len())?.to_be_bytes())
        .await?;
    writer.write_all(request).await?;
    writer
        .write_all(&u64::try_from(payload.len())?.to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.shutdown().await?;
    Ok(())
}

pub(super) async fn write_file_exchange(
    mut writer: impl tokio::io::AsyncWrite + Unpin,
    request: &[u8],
    mut input: tokio::fs::File,
    input_size: u64,
) -> Result<()> {
    writer.write_all(SIGNER_EXCHANGE_DOMAIN).await?;
    writer
        .write_all(&u64::try_from(request.len())?.to_be_bytes())
        .await?;
    writer.write_all(request).await?;
    writer.write_all(&input_size.to_be_bytes()).await?;
    let copied = tokio::io::copy(&mut input, &mut writer).await?;
    if copied != input_size {
        bail!("signer input changed while it was streamed");
    }
    writer.shutdown().await?;
    Ok(())
}

pub(super) async fn read_exchange_response_to_file(
    mut reader: impl AsyncRead + Unpin,
    maximum_output_bytes: u64,
    mut output: Option<tokio::fs::File>,
) -> Result<(Vec<u8>, Option<Sha256Digest>)> {
    use sha2::{Digest as _, Sha256};

    let mut domain = vec![0_u8; SIGNER_RESPONSE_DOMAIN.len()];
    reader.read_exact(&mut domain).await?;
    if domain != SIGNER_RESPONSE_DOMAIN {
        bail!("external signer returned the wrong response framing domain");
    }
    let response_length = read_u64(&mut reader).await?;
    if response_length == 0 || response_length > MAX_SIGNER_RESPONSE_BYTES {
        bail!("external signer response JSON exceeds its byte limit");
    }
    let mut response = vec![0_u8; usize::try_from(response_length)?];
    reader.read_exact(&mut response).await?;

    let output_length = read_u64(&mut reader).await?;
    if output_length > maximum_output_bytes {
        bail!("external signer transformed output exceeds its byte limit");
    }
    if output_length == 0 {
        if output.is_some() {
            bail!("transforming signer returned an empty output");
        }
    } else if output.is_none() {
        bail!("detached signer returned transformed output bytes");
    }
    let mut hasher = Sha256::new();
    let mut remaining = output_length;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64))?;
        reader.read_exact(&mut buffer[..wanted]).await?;
        if let Some(file) = output.as_mut() {
            file.write_all(&buffer[..wanted]).await?;
        }
        hasher.update(&buffer[..wanted]);
        remaining -= u64::try_from(wanted)?;
    }
    if let Some(file) = output.as_mut() {
        file.sync_all().await?;
    }
    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing).await? != 0 {
        bail!("external signer returned trailing exchange bytes");
    }
    let digest = (output_length != 0).then(|| Sha256Digest::from_bytes(hasher.finalize().into()));
    Ok((response, digest))
}

pub(super) async fn read_bounded(reader: impl AsyncRead + Unpin, maximum: u64) -> Result<Vec<u8>> {
    let limit = usize::try_from(maximum).context("external signer byte limit overflow")?;
    aos_proc::read_async_bounded(reader, limit)
        .await
        .map_err(|error| match error {
            aos_proc::ProcError::OutputLimitExceeded { .. } => {
                anyhow::anyhow!("external signer output exceeds its byte limit")
            }
            other => anyhow::Error::new(other),
        })
}

pub(super) async fn read_exchange_response(
    mut reader: impl AsyncRead + Unpin,
    maximum_output_bytes: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut domain = vec![0_u8; SIGNER_RESPONSE_DOMAIN.len()];
    reader.read_exact(&mut domain).await?;
    if domain != SIGNER_RESPONSE_DOMAIN {
        bail!("external signer returned the wrong response framing domain");
    }
    let response_length = read_u64(&mut reader).await?;
    if response_length == 0 || response_length > MAX_SIGNER_RESPONSE_BYTES {
        bail!("external signer response JSON exceeds its byte limit");
    }
    let mut response = vec![0_u8; usize::try_from(response_length)?];
    reader.read_exact(&mut response).await?;

    let output_length = read_u64(&mut reader).await?;
    if output_length > maximum_output_bytes {
        bail!("external signer transformed output exceeds its byte limit");
    }
    let mut output = vec![0_u8; usize::try_from(output_length)?];
    reader.read_exact(&mut output).await?;
    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing).await? != 0 {
        bail!("external signer returned trailing exchange bytes");
    }
    Ok((response, output))
}

pub(super) async fn write_batch_exchange(
    mut writer: impl tokio::io::AsyncWrite + Unpin,
    items: &[(Vec<u8>, &[u8])],
) -> Result<()> {
    writer.write_all(SIGNER_BATCH_REQUEST_DOMAIN).await?;
    writer
        .write_all(&u64::try_from(items.len())?.to_be_bytes())
        .await?;
    for (request, payload) in items {
        writer
            .write_all(&u64::try_from(request.len())?.to_be_bytes())
            .await?;
        writer.write_all(request).await?;
        writer
            .write_all(&u64::try_from(payload.len())?.to_be_bytes())
            .await?;
        writer.write_all(payload).await?;
    }
    writer.shutdown().await?;
    Ok(())
}

pub(super) async fn read_batch_exchange_response(
    mut reader: impl AsyncRead + Unpin,
    expected_count: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut domain = vec![0_u8; SIGNER_BATCH_RESPONSE_DOMAIN.len()];
    reader.read_exact(&mut domain).await?;
    if domain != SIGNER_BATCH_RESPONSE_DOMAIN {
        bail!("external signer returned the wrong batch response framing domain");
    }
    let count = read_u64(&mut reader).await?;
    if count != u64::try_from(expected_count)? {
        bail!("external signer batch returned {count} response(s), expected {expected_count}");
    }
    let mut responses = Vec::with_capacity(expected_count);
    for index in 0..expected_count {
        let length = read_u64(&mut reader).await?;
        if length == 0 || length > MAX_SIGNER_RESPONSE_BYTES {
            bail!("external signer batch response {index} exceeds its byte limit");
        }
        let mut response = vec![0_u8; usize::try_from(length)?];
        reader.read_exact(&mut response).await?;
        responses.push(response);
    }
    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing).await? != 0 {
        bail!("external signer returned trailing batch exchange bytes");
    }
    Ok(responses)
}

async fn read_u64(reader: &mut (impl AsyncRead + Unpin)) -> Result<u64> {
    let mut bytes = [0_u8; 8];
    reader.read_exact(&mut bytes).await?;
    Ok(u64::from_be_bytes(bytes))
}
