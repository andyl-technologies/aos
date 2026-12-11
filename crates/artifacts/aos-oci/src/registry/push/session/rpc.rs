//! OCI Distribution blob mount, upload lifecycle, manifest PUT/DELETE, and cancellation RPCs.

use super::super::*;
use super::checkpoint::{
    UploadCheckpoint, acknowledged_offset, checked_upload_url, is_checkpoint_name, load_checkpoint,
    open_private_state_directory, validate_upload_location,
};

pub(in super::super) enum MountOutcome {
    Mounted,
    Upload(UploadCheckpoint),
    Unavailable,
}

pub(in super::super) enum StartOutcome {
    Complete,
    Upload(UploadCheckpoint),
}

/// Parameters for publishing one OCI manifest or image index via [`put_manifest`].
pub(in crate::registry) struct ManifestPutRequest<'a> {
    #[cfg(unix)]
    pub(in crate::registry) direct: Option<&'a crate::registry::direct::DirectOciAuthority>,
    pub(in crate::registry) reference: &'a RegistryReference,
    pub(in crate::registry) manifest_reference: &'a str,
    pub(in crate::registry) media_type: MediaType,
    pub(in crate::registry) bytes: Vec<u8>,
    pub(in crate::registry) scope: &'a str,
    pub(in crate::registry) cancellation: Option<&'a CancellationToken>,
}

pub(in super::super) async fn try_mount(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    mount_sources: &[RepositoryName],
    cancellation: &CancellationToken,
) -> Result<MountOutcome> {
    for source in mount_sources {
        if source == reference.repository() {
            continue;
        }
        let source_scope = format!("repository:{source}:pull");
        let source_path = format!("v2/{source}/blobs/{}", descriptor.digest);
        let response = client
            .send(
                Method::HEAD,
                client.url(&source_path)?,
                &source_scope,
                &HeaderMap::new(),
                None,
                cancellation,
            )
            .await?;
        match response.status() {
            StatusCode::OK => validate_remote_blob_head(&response, descriptor)?,
            StatusCode::NOT_FOUND => continue,
            status => bail!("mount source blob check failed with HTTP {status}"),
        }

        let destination_scope = reference.scope("pull,push");
        let scopes = [destination_scope, source_scope];
        let repository = repository_path(reference);
        let path = format!("v2/{repository}/blobs/uploads/");
        let mut url = client.url(&path)?;
        url.query_pairs_mut()
            .append_pair("mount", &descriptor.digest.to_string())
            .append_pair("from", source.as_str())
            .append_pair("size", &descriptor.size.to_string());
        let response = client
            .send_scoped(
                Method::POST,
                url.clone(),
                &scopes,
                &HeaderMap::new(),
                Some(Bytes::new()),
                cancellation,
            )
            .await?;
        match response.status() {
            StatusCode::CREATED => {
                if let Some(remote_digest) = response.headers().get("docker-content-digest") {
                    let remote_digest = Sha256Digest::parse(
                        remote_digest
                            .to_str()
                            .context("mounted digest response header is not ASCII")?,
                    )?;
                    ensure!(
                        remote_digest == descriptor.digest,
                        "registry mounted a different blob digest"
                    );
                }
                return Ok(MountOutcome::Mounted);
            }
            StatusCode::ACCEPTED => {
                let location = resolve_location(&url, &response)?;
                validate_upload_location(client, &location)?;
                return Ok(MountOutcome::Upload(UploadCheckpoint {
                    schema: CHECKPOINT_SCHEMA.to_string(),
                    authority: reference.authority().to_string(),
                    repository: reference.repository().to_string(),
                    digest: descriptor.digest,
                    size: descriptor.size,
                    location: location.to_string(),
                    offset: 0,
                }));
            }
            StatusCode::NOT_FOUND => continue,
            status => bail!("cross-repository blob mount failed with HTTP {status}"),
        }
    }
    Ok(MountOutcome::Unavailable)
}

pub(in crate::registry) fn validate_remote_blob_head(
    response: &reqwest::Response,
    descriptor: &Descriptor,
) -> Result<()> {
    if let Some(length) = response.headers().get(CONTENT_LENGTH) {
        let length = length
            .to_str()
            .context("blob Content-Length is not ASCII")?
            .parse::<u64>()
            .context("blob Content-Length is invalid")?;
        ensure!(
            length == descriptor.size,
            "registry blob size differs from the local descriptor"
        );
    }
    if let Some(digest) = response.headers().get("docker-content-digest") {
        let digest = Sha256Digest::parse(
            digest
                .to_str()
                .context("blob digest response header is not ASCII")?,
        )?;
        ensure!(
            digest == descriptor.digest,
            "registry blob digest differs from the requested descriptor"
        );
    }
    Ok(())
}

pub(in super::super) async fn start_upload(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    scope: &str,
    cancellation: &CancellationToken,
) -> Result<StartOutcome> {
    let repository = repository_path(reference);
    let path = format!("v2/{repository}/blobs/uploads/");
    let mut url = client.url(&path)?;
    url.query_pairs_mut()
        .append_pair("digest", &descriptor.digest.to_string())
        .append_pair("size", &descriptor.size.to_string());
    let response = client
        .send(
            Method::POST,
            url.clone(),
            scope,
            &HeaderMap::new(),
            Some(Bytes::new()),
            cancellation,
        )
        .await?;
    if response.status() == StatusCode::CREATED {
        if let Some(remote_digest) = response.headers().get("docker-content-digest") {
            let remote_digest = Sha256Digest::parse(
                remote_digest
                    .to_str()
                    .context("upload-start digest response header is not ASCII")?,
            )?;
            ensure!(
                remote_digest == descriptor.digest,
                "registry reused a different blob at upload start"
            );
        }
        return Ok(StartOutcome::Complete);
    }
    check_response(&response, &[StatusCode::ACCEPTED], "starting blob upload")?;
    let location = resolve_location(&url, &response)?;
    validate_upload_location(client, &location)?;
    Ok(StartOutcome::Upload(UploadCheckpoint {
        schema: CHECKPOINT_SCHEMA.to_string(),
        authority: reference.authority().to_string(),
        repository: reference.repository().to_string(),
        digest: descriptor.digest,
        size: descriptor.size,
        location: location.to_string(),
        offset: 0,
    }))
}

pub(in super::super) async fn query_upload(
    client: &RegistryClient,
    location: &str,
    scope: &str,
    cancellation: &CancellationToken,
) -> Result<Option<(Url, u64)>> {
    let location = checked_upload_url(client, location)?;
    let response = client
        .send(
            Method::GET,
            location.clone(),
            scope,
            &HeaderMap::new(),
            None,
            cancellation,
        )
        .await?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    check_response(
        &response,
        &[StatusCode::NO_CONTENT, StatusCode::ACCEPTED],
        "querying blob upload",
    )?;
    let next = resolve_location(&location, &response).unwrap_or(location);
    validate_upload_location(client, &next)?;
    // Distribution omits Range for a live zero-byte session. `0-0` would mean
    // one accepted byte, so absence is the only unambiguous zero offset.
    let offset = acknowledged_offset(response.headers().get(RANGE))?.unwrap_or(0);
    Ok(Some((next, offset)))
}

/// Publishes exact manifest bytes or reuses an identical immutable legacy document.
///
/// # Errors
///
/// Refuses failed presence checks, publication authority, transport, response
/// status, or returned digest validation. An unknown PUT is never replayed.
pub(in crate::registry) async fn put_manifest(
    client: &RegistryClient,
    request: ManifestPutRequest<'_>,
) -> Result<()> {
    let ManifestPutRequest {
        #[cfg(unix)]
        direct,
        reference,
        manifest_reference,
        media_type,
        bytes,
        scope,
        cancellation,
    } = request;

    let repository = repository_path(reference);
    let path = format!("v2/{repository}/manifests/{manifest_reference}");
    let url = client.url(&path)?;
    let headers = build_headers([header("content-type", media_type.as_str())?]);
    let commit = CancellationToken::new();
    let cancellation = cancellation.unwrap_or(&commit);
    let expected_digest = Sha256Digest::digest(&bytes);
    let bytes = Bytes::from(bytes);
    #[cfg(unix)]
    let legacy = direct.is_none();
    #[cfg(not(unix))]
    let legacy = true;
    if legacy
        && manifest_reference == expected_digest.to_string()
        && manifest::already_present(
            client,
            url.clone(),
            scope,
            media_type,
            expected_digest,
            bytes.len(),
            cancellation,
        )
        .await?
    {
        return Ok(());
    }

    #[cfg(unix)]
    let response = if let Some(direct) = direct {
        // Hybrid receives this bounded document at the Worker only. Its
        // storage-local parser sends a signed compact projection to Native.
        direct
            .put_manifest(client, url, &headers, bytes, cancellation)
            .await?
    } else {
        client
            .send(Method::PUT, url, scope, &headers, Some(bytes), cancellation)
            .await?
    };
    #[cfg(not(unix))]
    let response = client
        .send(Method::PUT, url, scope, &headers, Some(bytes), cancellation)
        .await?;
    check_response(
        &response,
        &[StatusCode::CREATED, StatusCode::ACCEPTED],
        "manifest upload",
    )?;
    if let Some(remote_digest) = response.headers().get("docker-content-digest") {
        let remote_digest = Sha256Digest::parse(
            remote_digest
                .to_str()
                .context("manifest digest response header is not ASCII")?,
        )?;
        ensure!(
            remote_digest == expected_digest,
            "registry stored different manifest bytes"
        );
    }
    Ok(())
}

pub(in crate::registry) async fn delete_manifest(
    client: &RegistryClient,
    reference: &RegistryReference,
    cancellation: &CancellationToken,
) -> Result<()> {
    let ManifestReference::Digest(digest) = reference.manifest_reference() else {
        bail!("manifest deletion requires an immutable @sha256 digest reference");
    };
    ensure_not_cancelled(cancellation)?;
    let repository = repository_path(reference);
    let path = format!("v2/{repository}/manifests/{digest}");
    let response = client
        .send(
            Method::DELETE,
            client.url(&path)?,
            &reference.scope("pull,push"),
            &HeaderMap::new(),
            None,
            cancellation,
        )
        .await?;
    check_response(
        &response,
        &[StatusCode::ACCEPTED, StatusCode::NOT_FOUND],
        "manifest digest deletion",
    )
}

pub(in crate::registry) async fn cancel_uploads(
    client: &RegistryClient,
    reference: &RegistryReference,
    state_path: &Path,
    cancellation: &CancellationToken,
) -> Result<usize> {
    ensure_not_cancelled(cancellation)?;
    let state_directory = open_private_state_directory(state_path, reference)?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&state_directory)? {
        let entry = entry.context("reading upload-state directory")?;
        let name = entry
            .file_name()
            .to_str()
            .context("upload checkpoint name is not UTF-8")?;
        if is_checkpoint_name(name) {
            names.push(name.to_string());
        }
    }
    names.sort();

    let scope = reference.scope("pull,push");
    let mut cancelled = 0_usize;
    for name in names {
        ensure_not_cancelled(cancellation)?;
        let checkpoint = load_checkpoint(&state_directory, &name)?
            .context("upload checkpoint disappeared during cancellation")?;
        ensure!(
            checkpoint.authority == reference.authority()
                && checkpoint.repository == reference.repository().as_str(),
            "upload checkpoint belongs to a different repository"
        );
        let location = checked_upload_url(client, &checkpoint.location)?;
        cancel_upload(client, location, &scope, cancellation).await?;
        rustix::fs::unlinkat(
            &state_directory,
            name.as_str(),
            rustix::fs::AtFlags::empty(),
        )
        .context("removing cancelled upload checkpoint")?;
        cancelled = cancelled
            .checked_add(1)
            .context("cancelled upload count overflow")?;
    }
    Ok(cancelled)
}

pub(in super::super) async fn cancel_upload(
    client: &RegistryClient,
    location: Url,
    scope: &str,
    cancellation: &CancellationToken,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + UPLOAD_CANCELLATION_RETRY_WINDOW;
    let mut retry_delay = UPLOAD_CANCELLATION_INITIAL_RETRY_DELAY;
    let headers = HeaderMap::new();
    loop {
        let request_deadline =
            (tokio::time::Instant::now() + UPLOAD_CANCELLATION_REQUEST_TIMEOUT).min(deadline);
        let response = tokio::select! {
            () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
            response = tokio::time::timeout_at(
                request_deadline,
                client.send(
                    Method::DELETE,
                    location.clone(),
                    scope,
                    &headers,
                    None,
                    cancellation,
                ),
            ) => response,
        };
        let Ok(response) = response else {
            retry_delay = wait_for_upload_cancellation_retry(deadline, retry_delay, cancellation)
                .await
                .context("last upload cancellation attempt timed out")?;
            continue;
        };
        let response = response?;
        if response.status() != StatusCode::SERVICE_UNAVAILABLE {
            return check_response(
                &response,
                &[
                    StatusCode::ACCEPTED,
                    StatusCode::NO_CONTENT,
                    StatusCode::NOT_FOUND,
                ],
                "upload cancellation",
            );
        }

        // A cancelled PATCH future can leave its server-side transaction in
        // flight. DELETE is idempotent, so retry the resulting 503 within one
        // explicit window without discarding the checkpoint that makes later
        // cleanup safe.
        retry_delay = wait_for_upload_cancellation_retry(deadline, retry_delay, cancellation)
            .await
            .context("last upload cancellation attempt returned HTTP 503 Service Unavailable")?;
    }
}

pub(in super::super) async fn wait_for_upload_cancellation_retry(
    deadline: tokio::time::Instant,
    retry_delay: Duration,
    cancellation: &CancellationToken,
) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    ensure!(
        !remaining.is_zero(),
        "upload cancellation retry window elapsed"
    );
    let delay = retry_delay.min(remaining);
    tokio::select! {
        () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
        () = tokio::time::sleep(delay) => {}
    }
    // Preserve the last failed attempt instead of issuing a zero-budget request.
    ensure!(
        tokio::time::Instant::now() < deadline,
        "upload cancellation retry window elapsed"
    );
    Ok(retry_delay
        .saturating_mul(2)
        .min(UPLOAD_CANCELLATION_MAX_RETRY_DELAY))
}

pub(in super::super) fn selected_index_bytes(
    root: &Path,
    verified: &VerifiedImage,
) -> Result<(Vec<u8>, Sha256Digest)> {
    let source = read_root_file(root, "index.json")?;
    let source_digest = Sha256Digest::digest(&source);
    ensure!(
        source_digest == verified.index_digest,
        "source OCI index changed during push"
    );
    let index = ImageIndex::from_json(&source).context("validating source OCI index")?;
    if index.manifests.len() == 1 && index.manifests[0].digest == verified.manifest.digest {
        return Ok((source, source_digest));
    }

    let mut manifest = verified.manifest.clone();
    manifest.platform = Some(verified.platform.clone());
    let selected = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![manifest],
        subject: None,
        annotations: index.annotations,
    };
    selected.validate()?;
    let bytes = to_canonical_json(&selected)?;
    let digest = Sha256Digest::digest(&bytes);
    Ok((bytes, digest))
}
