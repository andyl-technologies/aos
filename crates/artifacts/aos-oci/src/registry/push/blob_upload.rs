//! Resumable OCI Distribution blob upload strategies (mount, chunked `PATCH`,
//! and digest-verified `PUT` finalization).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};

use anyhow::{Context, Result, bail, ensure};
use aos_oci_types::{Descriptor, RepositoryName, Sha256Digest};
use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt as _};
use reqwest::header::{HeaderMap, RANGE};
use reqwest::{Method, StatusCode};

use super::session::{
    MountOutcome, StartOutcome, UploadCheckpoint, acknowledged_offset, checked_upload_url,
    checkpoint_name, load_checkpoint, query_upload, save_checkpoint, start_upload, try_mount,
    validate_checkpoint, validate_remote_blob_head, validate_upload_location,
};
use crate::layout::open_verified_blob;
use crate::reference::RegistryReference;
use crate::registry::{
    PushOptions, RegistryClient, TransferEvent, build_headers, check_response, emit,
    ensure_not_cancelled, header, repository_path, resolve_location,
};

/// Shared per-push context passed across blob upload phases.
struct BlobUploadContext<'a> {
    client: &'a RegistryClient,
    reference: &'a RegistryReference,
    scope: &'a str,
    state_directory: &'a File,
    options: &'a PushOptions,
    mount_sources: &'a [RepositoryName],
}

/// Uploads independent blobs with a bounded number of legacy transfer slots.
pub(super) async fn upload_blobs(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptors: &[Descriptor],
    scope: &str,
    state_directory: &File,
    options: &PushOptions,
    mount_sources: &[RepositoryName],
) -> Result<()> {
    // Each slot retains at most one upload chunk. Individual checkpoints remain
    // independent, and callers wait for every blob before publishing manifests.
    const CONCURRENT_BLOB_UPLOADS: usize = 4;
    // An image may reference the same layer more than once. Its single
    // checkpoint must have one owner even when other blobs run concurrently.
    let mut seen = BTreeSet::new();
    let mut uploads = Vec::new();
    for descriptor in descriptors {
        if seen.insert(descriptor.digest) {
            uploads.push(upload_blob(
                client,
                reference,
                descriptor,
                scope,
                state_directory,
                options,
                mount_sources,
            ));
        }
    }

    futures_util::stream::iter(uploads)
        .buffer_unordered(CONCURRENT_BLOB_UPLOADS)
        .try_collect::<Vec<_>>()
        .await?;
    Ok(())
}

/// Uploads one verified blob if absent, resuming from a saved checkpoint or
/// mounting from an authorized source repository when possible.
pub(super) async fn upload_blob(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    scope: &str,
    state_directory: &File,
    options: &PushOptions,
    mount_sources: &[RepositoryName],
) -> Result<()> {
    let ctx = BlobUploadContext {
        client,
        reference,
        scope,
        state_directory,
        options,
        mount_sources,
    };

    ensure_not_cancelled(&ctx.options.cancellation)?;
    emit(
        &ctx.options.events,
        TransferEvent::Checking {
            digest: descriptor.digest.to_string(),
        },
    );
    if check_remote_blob_present(&ctx, descriptor).await? {
        complete_event(ctx.options, descriptor);
        return Ok(());
    }

    let checkpoint_name = checkpoint_name(ctx.reference, &descriptor.digest);
    let Some(mut checkpoint) = resolve_upload_session(&ctx, descriptor, &checkpoint_name).await?
    else {
        complete_event(ctx.options, descriptor);
        return Ok(());
    };
    save_checkpoint(ctx.state_directory, &checkpoint_name, &checkpoint)?;

    upload_blob_chunks(&ctx, descriptor, &checkpoint_name, &mut checkpoint).await?;
    finalize_blob_upload(&ctx, descriptor, &checkpoint_name, &checkpoint).await?;
    complete_event(ctx.options, descriptor);
    Ok(())
}

async fn check_remote_blob_present(
    ctx: &BlobUploadContext<'_>,
    descriptor: &Descriptor,
) -> Result<bool> {
    let repository = repository_path(ctx.reference);
    let blob_path = format!("v2/{repository}/blobs/{}", descriptor.digest);
    let response = ctx
        .client
        .send(
            Method::HEAD,
            ctx.client.url(&blob_path)?,
            ctx.scope,
            &HeaderMap::new(),
            None,
            &ctx.options.cancellation,
        )
        .await?;
    match response.status() {
        StatusCode::OK => {
            validate_remote_blob_head(&response, descriptor)?;
            Ok(true)
        }
        StatusCode::NOT_FOUND => Ok(false),
        status => bail!("blob existence check failed with HTTP {status}"),
    }
}

/// Resolves an active upload checkpoint, returning `Ok(None)` when the registry
/// already completed the blob via cross-repository mount or instant start.
async fn resolve_upload_session(
    ctx: &BlobUploadContext<'_>,
    descriptor: &Descriptor,
    checkpoint_name: &str,
) -> Result<Option<UploadCheckpoint>> {
    match load_checkpoint(ctx.state_directory, checkpoint_name)? {
        Some(checkpoint) => {
            validate_checkpoint(ctx.client, ctx.reference, descriptor, &checkpoint)?;
            match query_upload(
                ctx.client,
                &checkpoint.location,
                ctx.scope,
                &ctx.options.cancellation,
            )
            .await?
            {
                Some((location, offset)) => Ok(Some(UploadCheckpoint {
                    location: location.to_string(),
                    offset,
                    ..checkpoint
                })),
                None => match start_upload(
                    ctx.client,
                    ctx.reference,
                    descriptor,
                    ctx.scope,
                    &ctx.options.cancellation,
                )
                .await?
                {
                    StartOutcome::Upload(checkpoint) => Ok(Some(checkpoint)),
                    StartOutcome::Complete => Ok(None),
                },
            }
        }
        None => match try_mount(
            ctx.client,
            ctx.reference,
            descriptor,
            ctx.mount_sources,
            &ctx.options.cancellation,
        )
        .await?
        {
            MountOutcome::Mounted => Ok(None),
            MountOutcome::Upload(checkpoint) => Ok(Some(checkpoint)),
            MountOutcome::Unavailable => match start_upload(
                ctx.client,
                ctx.reference,
                descriptor,
                ctx.scope,
                &ctx.options.cancellation,
            )
            .await?
            {
                StartOutcome::Upload(checkpoint) => Ok(Some(checkpoint)),
                StartOutcome::Complete => Ok(None),
            },
        },
    }
}

/// Streams verified blob chunks via resumable `PATCH` requests until every byte
/// of `descriptor` is acknowledged.
async fn upload_blob_chunks(
    ctx: &BlobUploadContext<'_>,
    descriptor: &Descriptor,
    checkpoint_name: &str,
    checkpoint: &mut UploadCheckpoint,
) -> Result<()> {
    let mut file = open_verified_blob(&ctx.options.source, descriptor)?;
    file.seek(SeekFrom::Start(checkpoint.offset))
        .context("seeking to resumed upload offset")?;
    let mut buffer = vec![0_u8; ctx.options.chunk_bytes];
    while checkpoint.offset < descriptor.size {
        ensure_not_cancelled(&ctx.options.cancellation)?;
        let remaining = descriptor.size - checkpoint.offset;
        let wanted = usize::try_from(remaining.min(ctx.options.chunk_bytes as u64))
            .context("upload chunk length conversion")?;
        file.read_exact(&mut buffer[..wanted])
            .context("reading OCI upload chunk")?;
        let start = checkpoint.offset;
        let end = start
            .checked_add(u64::try_from(wanted).context("upload chunk size conversion")?)
            .and_then(|offset| offset.checked_sub(1))
            .context("upload range overflow")?;
        let headers = build_headers([
            header("content-type", "application/octet-stream")?,
            header("content-range", &format!("{start}-{end}"))?,
        ]);
        let location = checked_upload_url(ctx.client, &checkpoint.location)?;
        let response = ctx
            .client
            .send(
                Method::PATCH,
                location.clone(),
                ctx.scope,
                &headers,
                Some(Bytes::copy_from_slice(&buffer[..wanted])),
                &ctx.options.cancellation,
            )
            .await?;
        check_response(&response, &[StatusCode::ACCEPTED], "blob upload chunk")?;
        let next_location = resolve_location(&location, &response)?;
        validate_upload_location(ctx.client, &next_location)?;
        checkpoint.location = next_location.to_string();
        let submitted_end = end
            .checked_add(1)
            .context("upload acknowledgement overflow")?;
        checkpoint.offset =
            acknowledged_offset(response.headers().get(RANGE))?.unwrap_or(submitted_end);
        ensure!(
            checkpoint.offset > start && checkpoint.offset <= submitted_end,
            "registry acknowledged an offset outside the submitted upload range"
        );
        save_checkpoint(ctx.state_directory, checkpoint_name, checkpoint)?;
        emit(
            &ctx.options.events,
            TransferEvent::Uploading {
                digest: descriptor.digest.to_string(),
                offset: checkpoint.offset,
                total: descriptor.size,
            },
        );
        file.seek(SeekFrom::Start(checkpoint.offset))
            .context("seeking to acknowledged upload offset")?;
    }
    Ok(())
}

/// Completes a chunked blob upload with a digest-bound `PUT`, verifies any
/// returned digest header, and removes the persisted checkpoint.
async fn finalize_blob_upload(
    ctx: &BlobUploadContext<'_>,
    descriptor: &Descriptor,
    checkpoint_name: &str,
    checkpoint: &UploadCheckpoint,
) -> Result<()> {
    ensure_not_cancelled(&ctx.options.cancellation)?;
    let mut finalize = checked_upload_url(ctx.client, &checkpoint.location)?;
    finalize
        .query_pairs_mut()
        .append_pair("digest", &descriptor.digest.to_string());
    let response = ctx
        .client
        .send(
            Method::PUT,
            finalize,
            ctx.scope,
            &HeaderMap::new(),
            Some(Bytes::new()),
            &ctx.options.cancellation,
        )
        .await?;
    let finalized = response.status() == StatusCode::CREATED;
    if !finalized {
        ensure!(
            matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::CONFLICT
            ) && remote_blob_exists(ctx, descriptor).await?,
            "blob upload finalization failed with HTTP {}",
            response.status()
        );
    }
    if finalized && let Some(remote_digest) = response.headers().get("docker-content-digest") {
        let remote_digest = Sha256Digest::parse(
            remote_digest
                .to_str()
                .context("upload digest response header is not ASCII")?,
        )?;
        ensure!(
            remote_digest == descriptor.digest,
            "registry finalized a different blob digest"
        );
    }
    match rustix::fs::unlinkat(
        ctx.state_directory,
        checkpoint_name,
        rustix::fs::AtFlags::empty(),
    ) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error).context("removing completed upload checkpoint"),
    }
    Ok(())
}

async fn remote_blob_exists(ctx: &BlobUploadContext<'_>, descriptor: &Descriptor) -> Result<bool> {
    let repository = repository_path(ctx.reference);
    let path = format!("v2/{repository}/blobs/{}", descriptor.digest);
    let response = ctx
        .client
        .send(
            Method::HEAD,
            ctx.client.url(&path)?,
            ctx.scope,
            &HeaderMap::new(),
            None,
            &ctx.options.cancellation,
        )
        .await?;
    match response.status() {
        StatusCode::OK => {
            validate_remote_blob_head(&response, descriptor)?;
            Ok(true)
        }
        StatusCode::NOT_FOUND => Ok(false),
        status => bail!("blob race verification failed with HTTP {status}"),
    }
}

fn complete_event(options: &PushOptions, descriptor: &Descriptor) {
    emit(
        &options.events,
        TransferEvent::Complete {
            digest: descriptor.digest.to_string(),
            size: descriptor.size,
        },
    );
}
