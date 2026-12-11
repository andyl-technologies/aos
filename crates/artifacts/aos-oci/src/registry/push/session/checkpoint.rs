//! Private upload-state directory locking, checkpoint persistence, and Range parsing.
//!
//! Persists per-blob upload session checkpoints inside an AOS-owned `0700`
//! directory, validates same-origin upload `Location` URLs against SSRF or
//! scheme downgrade, and parses Distribution `Range` offsets.

use super::super::*;

/// Persisted blob upload session checkpoint stored inside the private state directory.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct UploadCheckpoint {
    pub(in super::super) schema: String,
    pub(in super::super) authority: String,
    pub(in super::super) repository: String,
    pub(in super::super) digest: Sha256Digest,
    pub(in super::super) size: u64,
    pub(in super::super) location: String,
    pub(in super::super) offset: u64,
}

/// Maximum bytes read from a single persisted upload checkpoint file.
pub(super) const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;

/// Maximum bytes read from the `.aos-oci-upload-state` directory ownership marker.
pub(super) const MAX_STATE_MARKER_BYTES: usize = 4096;

pub(in super::super) fn is_checkpoint_name(name: &str) -> bool {
    name.len() == 64 + ".json".len()
        && name.ends_with(".json")
        && name[..64].bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(in super::super) fn checkpoint_name(
    reference: &RegistryReference,
    digest: &Sha256Digest,
) -> String {
    let authority = reference.authority().as_bytes();
    let repository = reference.repository().as_str().as_bytes();
    let digest_bytes = digest.as_bytes();
    let mut key =
        Vec::with_capacity(authority.len() + 1 + repository.len() + 1 + digest_bytes.len());
    key.extend_from_slice(authority);
    key.push(0);
    key.extend_from_slice(repository);
    key.push(0);
    key.extend_from_slice(digest_bytes);
    format!("{}.json", aos_core::digest::sha256_hex(&key))
}

pub(in super::super) fn load_checkpoint(
    directory: &File,
    name: &str,
) -> Result<Option<UploadCheckpoint>> {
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
    let bytes = aos_fs::read_bounded(&mut file, MAX_CHECKPOINT_BYTES)
        .context("reading upload checkpoint")?;
    let checkpoint: UploadCheckpoint =
        serde_json::from_slice(&bytes).context("decoding upload checkpoint")?;
    ensure!(
        checkpoint.schema == CHECKPOINT_SCHEMA,
        "unsupported upload checkpoint schema"
    );
    Ok(Some(checkpoint))
}

pub(in super::super) fn save_checkpoint(
    directory: &File,
    name: &str,
    checkpoint: &UploadCheckpoint,
) -> Result<()> {
    let bytes = serde_json::to_vec(checkpoint).context("encoding upload checkpoint")?;
    aos_fs::write_atomic_at(
        directory,
        OsStr::new(name),
        &bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .context("persisting upload checkpoint")
}

pub(in super::super) fn validate_checkpoint(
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

pub(in super::super) fn checked_upload_url(client: &RegistryClient, value: &str) -> Result<Url> {
    let url = Url::parse(value).context("upload checkpoint Location is not a URL")?;
    validate_upload_location(client, &url)?;
    Ok(url)
}

pub(in super::super) fn validate_upload_location(client: &RegistryClient, url: &Url) -> Result<()> {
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

pub(in super::super) fn acknowledged_offset(range: Option<&HeaderValue>) -> Result<Option<u64>> {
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

pub(in super::super) fn open_private_state_directory(
    path: &Path,
    reference: &RegistryReference,
) -> Result<File> {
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

pub(in super::super) fn open_state_marker(directory: &File) -> Result<Option<Vec<u8>>> {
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

pub(in super::super) fn write_new_state_marker(directory: &File, bytes: &[u8]) -> Result<()> {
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
