//! Blob mount/upload sessions, manifest publishing, cancellation, and checkpoint persistence.

use super::*;

pub(super) enum MountOutcome {
    Mounted,
    Upload(UploadCheckpoint),
    Unavailable,
}

pub(super) enum StartOutcome {
    Complete,
    Upload(UploadCheckpoint),
}

pub(super) async fn try_mount(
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

pub(super) async fn start_upload(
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

pub(super) async fn query_upload(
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
/// Refuses failed presence checks, publication authority, transport, response
/// status, or returned digest validation. An unknown PUT is never replayed.
#[allow(clippy::too_many_arguments)]
pub(in crate::registry) async fn put_manifest(
    client: &RegistryClient,
    #[cfg(unix)] direct: Option<&crate::registry::direct::DirectOciAuthority>,
    reference: &RegistryReference,
    manifest_reference: &str,
    media_type: MediaType,
    bytes: Vec<u8>,
    scope: &str,
    cancellation: Option<&CancellationToken>,
) -> Result<()> {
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

pub(super) async fn cancel_upload(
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
            retry_delay =
                wait_for_upload_cancellation_retry(deadline, retry_delay, cancellation)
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

pub(super) async fn wait_for_upload_cancellation_retry(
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

pub(super) fn is_checkpoint_name(name: &str) -> bool {
    name.len() == 64 + ".json".len()
        && name.ends_with(".json")
        && name[..64].bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn selected_index_bytes(root: &Path, verified: &VerifiedImage) -> Result<(Vec<u8>, Sha256Digest)> {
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UploadCheckpoint {
    pub(super) schema: String,
    pub(super) authority: String,
    pub(super) repository: String,
    pub(super) digest: Sha256Digest,
    pub(super) size: u64,
    pub(super) location: String,
    pub(super) offset: u64,
}

pub(super) fn checkpoint_name(reference: &RegistryReference, digest: &Sha256Digest) -> String {
    let mut hasher = Sha256::new();
    hasher.update(reference.authority().as_bytes());
    hasher.update(b"\0");
    hasher.update(reference.repository().as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(digest.as_bytes());
    format!("{}.json", hex::encode(hasher.finalize()))
}

/// Maximum bytes read from a single persisted upload checkpoint file.
const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;

/// Maximum bytes read from the `.aos-oci-upload-state` directory ownership marker.
const MAX_STATE_MARKER_BYTES: usize = 4096;

pub(super) fn load_checkpoint(directory: &File, name: &str) -> Result<Option<UploadCheckpoint>> {
    let descriptor = match rustix::fs::openat(
        directory,
        name,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error).context("opening upload checkpoint"),
    };
    let mut file = File::from(descriptor);
    let metadata = file.metadata()?;
    ensure!(
        metadata.file_type().is_file(),
        "upload checkpoint is not a regular file"
    );
    ensure!(
        metadata.len() <= MAX_CHECKPOINT_BYTES as u64,
        "upload checkpoint is oversized"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(
            metadata.nlink() == 1,
            "upload checkpoint must not be hard-linked"
        );
    }
    // Bound the read itself so concurrent file growth after `metadata()` cannot
    // exhaust memory before the size check runs.
    let bytes =
        aos_fs::read_bounded(&mut file, MAX_CHECKPOINT_BYTES).context("reading upload checkpoint")?;
    let checkpoint: UploadCheckpoint =
        serde_json::from_slice(&bytes).context("decoding upload checkpoint")?;
    ensure!(
        checkpoint.schema == CHECKPOINT_SCHEMA,
        "unsupported upload checkpoint schema"
    );
    Ok(Some(checkpoint))
}

pub(super) fn save_checkpoint(directory: &File, name: &str, checkpoint: &UploadCheckpoint) -> Result<()> {
    let bytes = serde_json::to_vec(checkpoint).context("encoding upload checkpoint")?;
    aos_fs::write_atomic_at(
        directory,
        OsStr::new(name),
        &bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .context("persisting upload checkpoint")
}

pub(super) fn validate_checkpoint(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    checkpoint: &UploadCheckpoint,
) -> Result<()> {
    ensure!(
        checkpoint.schema == CHECKPOINT_SCHEMA,
        "unsupported upload checkpoint schema"
    );
    ensure!(
        checkpoint.authority == reference.authority(),
        "upload checkpoint authority mismatch"
    );
    ensure!(
        checkpoint.repository == reference.repository().as_str(),
        "upload checkpoint repository mismatch"
    );
    ensure!(
        checkpoint.digest == descriptor.digest,
        "upload checkpoint digest mismatch"
    );
    ensure!(
        checkpoint.size == descriptor.size,
        "upload checkpoint size mismatch"
    );
    ensure!(
        checkpoint.offset <= descriptor.size,
        "upload checkpoint offset exceeds blob size"
    );
    checked_upload_url(client, &checkpoint.location).map(|_| ())
}

pub(super) fn checked_upload_url(client: &RegistryClient, value: &str) -> Result<Url> {
    let url = Url::parse(value).context("upload checkpoint Location is not a URL")?;
    validate_upload_location(client, &url)?;
    Ok(url)
}

pub(super) fn validate_upload_location(client: &RegistryClient, url: &Url) -> Result<()> {
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "upload Location contains credentials"
    );
    ensure!(
        url.fragment().is_none(),
        "upload Location contains a fragment"
    );
    ensure!(
        url.scheme() == client.inner.origin.scheme()
            && url.host() == client.inner.origin.host()
            && url.port_or_known_default() == client.inner.origin.port_or_known_default(),
        "upload Location changes registry authority"
    );
    Ok(())
}

pub(super) fn acknowledged_offset(range: Option<&HeaderValue>) -> Result<Option<u64>> {
    let Some(range) = range else {
        return Ok(None);
    };
    let range = range.to_str().context("upload Range header is not ASCII")?;
    let range = range.strip_prefix("bytes=").unwrap_or(range);
    let (start, end) = range
        .split_once('-')
        .context("malformed upload Range header")?;
    ensure!(start == "0", "upload Range does not start at zero");
    let end = end
        .parse::<u64>()
        .context("invalid upload Range endpoint")?;
    end.checked_add(1)
        .map(Some)
        .context("upload Range endpoint overflow")
}

pub(super) fn open_private_state_directory(path: &Path, reference: &RegistryReference) -> Result<File> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_dir(),
                "OCI upload state must be a non-symlink directory"
            );
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("reading OCI upload-state destination"),
    };
    if !existed {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .with_context(|| format!("creating OCI upload state at {}", path.display()))?;
    }
    let descriptor = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .context("opening private upload-state directory")?;
    let directory = File::from(descriptor);
    let identity = format!(
        "{UPLOAD_STATE_SCHEMA}\nauthority={}\nrepository={}\n",
        reference.authority(),
        reference.repository()
    );
    match open_state_marker(&directory)? {
        Some(bytes) => ensure!(
            bytes == identity.as_bytes(),
            "OCI upload state belongs to a different repository"
        ),
        None if existed => bail!("existing OCI upload-state directory is not owned by AOS"),
        None => write_new_state_marker(&directory, identity.as_bytes())?,
    }
    rustix::fs::fchmod(
        &directory,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR | rustix::fs::Mode::XUSR,
    )
    .context("setting private upload-state directory mode")?;
    Ok(directory)
}

pub(super) fn open_state_marker(directory: &File) -> Result<Option<Vec<u8>>> {
    let descriptor = match rustix::fs::openat(
        directory,
        ".aos-oci-upload-state",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error).context("opening OCI upload-state marker"),
    };
    let mut file = File::from(descriptor);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "OCI upload-state marker is not regular");
    ensure!(
        metadata.len() <= MAX_STATE_MARKER_BYTES as u64,
        "OCI upload-state marker is oversized"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(
            metadata.nlink() == 1,
            "OCI upload-state marker must not be hard-linked"
        );
    }
    let bytes = aos_fs::read_bounded(&mut file, MAX_STATE_MARKER_BYTES)
        .context("reading OCI upload-state marker")?;
    Ok(Some(bytes))
}

pub(super) fn write_new_state_marker(directory: &File, bytes: &[u8]) -> Result<()> {
    let descriptor = rustix::fs::openat(
        directory,
        ".aos-oci-upload-state",
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .context("creating OCI upload-state marker")?;
    let mut file = File::from(descriptor);
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod bounded_read_tests {
    use super::*;

    #[test]
    fn load_checkpoint_and_state_marker_enforce_byte_bounds() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = File::open(temp.path()).expect("open dir");

        fs::write(
            temp.path().join("oversized.json"),
            vec![b' '; MAX_CHECKPOINT_BYTES + 1],
        )
        .expect("write oversized checkpoint");
        assert!(load_checkpoint(&dir, "oversized.json").is_err());

        fs::write(
            temp.path().join(".aos-oci-upload-state"),
            vec![b'a'; MAX_STATE_MARKER_BYTES + 1],
        )
        .expect("write oversized marker");
        assert!(open_state_marker(&dir).is_err());

        fs::write(temp.path().join(".aos-oci-upload-state"), b"valid-marker")
            .expect("write valid marker");
        assert_eq!(
            open_state_marker(&dir).expect("read valid marker"),
            Some(b"valid-marker".to_vec())
        );
    }

    fn test_client_and_ref() -> (RegistryClient, RegistryReference, Descriptor) {
        let reference = RegistryReference::parse("registry.example.test/team/app:v1")
            .expect("parse reference");
        let client = RegistryClient::new(&reference, Some("https://registry.example.test"), None)
            .expect("build client");
        let digest = Sha256Digest::digest(b"hello-blob");
        let descriptor = Descriptor {
            media_type: MediaType::OciLayerTar,
            digest,
            size: 10,
            urls: Vec::new(),
            annotations: aos_oci_types::Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        };
        (client, reference, descriptor)
    }

    async fn raw_head_response(headers: &str) -> reqwest::Response {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let raw = format!("HTTP/1.1 200 OK\r\n{headers}Connection: close\r\n\r\n");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 2048];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(raw.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        client
            .head(format!("http://{addr}/v2/repo/blobs/sha256:0"))
            .send()
            .await
            .expect("send head")
    }

    #[tokio::test]
    async fn validate_remote_blob_head_checks_length_and_digest() {
        let (_, _, descriptor) = test_client_and_ref();
        let other_digest = Sha256Digest::digest(b"different");

        let ok = raw_head_response(&format!(
            "Content-Length: 10\r\nDocker-Content-Digest: {}\r\n",
            descriptor.digest
        ))
        .await;
        validate_remote_blob_head(&ok, &descriptor).expect("matching HEAD must pass");

        let wrong_len = raw_head_response(&format!(
            "Content-Length: 99\r\nDocker-Content-Digest: {}\r\n",
            descriptor.digest
        ))
        .await;
        assert!(validate_remote_blob_head(&wrong_len, &descriptor).is_err());

        let wrong_digest = raw_head_response(&format!(
            "Content-Length: 10\r\nDocker-Content-Digest: {other_digest}\r\n"
        ))
        .await;
        assert!(validate_remote_blob_head(&wrong_digest, &descriptor).is_err());

        let bad_digest =
            raw_head_response("Content-Length: 10\r\nDocker-Content-Digest: not-a-digest\r\n")
                .await;
        assert!(validate_remote_blob_head(&bad_digest, &descriptor).is_err());
    }

    #[test]
    fn acknowledged_offset_parses_valid_ranges_and_rejects_malformed() {
        assert_eq!(acknowledged_offset(None).expect("none"), None);
        assert_eq!(
            acknowledged_offset(Some(&HeaderValue::from_static("0-0"))).expect("0-0"),
            Some(1)
        );
        assert_eq!(
            acknowledged_offset(Some(&HeaderValue::from_static("bytes=0-9"))).expect("bytes=0-9"),
            Some(10)
        );

        for bad in [
            "1-9",
            "bytes=5-9",
            "0",
            "0-abc",
            "0-18446744073709551615",
            "0--1",
        ] {
            let value = HeaderValue::from_str(bad).expect("header value");
            assert!(
                acknowledged_offset(Some(&value)).is_err(),
                "expected invalid range: {bad}"
            );
        }
    }

    #[test]
    fn validate_upload_location_blocks_ssrf_downgrade_credentials_and_fragments() {
        let (client, _, _) = test_client_and_ref();

        let valid = Url::parse("https://registry.example.test/v2/team/app/blobs/uploads/123")
            .expect("valid url");
        validate_upload_location(&client, &valid).expect("same origin must pass");

        for rejected in [
            "http://registry.example.test/v2/team/app/blobs/uploads/123",
            "https://169.254.169.254/latest/meta-data",
            "https://evil.example.test/v2/team/app/blobs/uploads/123",
            "https://registry.example.test:8443/v2/team/app/blobs/uploads/123",
            "https://user:pass@registry.example.test/v2/team/app/blobs/uploads/123",
            "https://registry.example.test/v2/team/app/blobs/uploads/123#frag",
        ] {
            let url = Url::parse(rejected).expect("parse url");
            assert!(
                validate_upload_location(&client, &url).is_err(),
                "expected upload location rejection: {rejected}"
            );
        }
    }

    #[test]
    fn validate_checkpoint_rejects_tampered_fields() {
        let (client, reference, descriptor) = test_client_and_ref();
        let valid = UploadCheckpoint {
            schema: CHECKPOINT_SCHEMA.to_string(),
            authority: reference.authority().to_string(),
            repository: reference.repository().to_string(),
            digest: descriptor.digest,
            size: descriptor.size,
            location: "https://registry.example.test/v2/team/app/blobs/uploads/u1".to_string(),
            offset: 5,
        };
        validate_checkpoint(&client, &reference, &descriptor, &valid)
            .expect("valid checkpoint must pass");

        let mut bad_schema = valid.clone();
        bad_schema.schema = "aos.oci.upload-checkpoint/v999".to_string();
        assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_schema).is_err());

        let mut bad_auth = valid.clone();
        bad_auth.authority = "other.example.test".to_string();
        assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_auth).is_err());

        let mut bad_repo = valid.clone();
        bad_repo.repository = "team/other".to_string();
        assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_repo).is_err());

        let mut bad_digest = valid.clone();
        bad_digest.digest = Sha256Digest::digest(b"tampered");
        assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_digest).is_err());

        let mut bad_size = valid.clone();
        bad_size.size = descriptor.size + 1;
        assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_size).is_err());

        let mut bad_offset = valid.clone();
        bad_offset.offset = descriptor.size + 1;
        assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_offset).is_err());

        let mut ssrf_loc = valid;
        ssrf_loc.location = "https://attacker.example.test/upload".to_string();
        assert!(validate_checkpoint(&client, &reference, &descriptor, &ssrf_loc).is_err());
    }
}
