//! Private local OCI pull-state directory and descriptor verification.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use aos_oci_types::{Descriptor, Sha256Digest};

use super::super::PullOptions;
use crate::reference::RegistryReference;

const PULL_STATE_SCHEMA: &str = "aos.oci.pull-state/v1";

/// Descriptor-anchored local pull destination for resumable OCI blob transfers.
#[derive(Clone)]
pub(super) struct PullDestination {
    root: Arc<File>,
    blobs: Arc<File>,
}

impl PullDestination {
    /// Opens or initializes a private `0o700` OCI pull-state directory bound to
    /// `reference` and `options.platform`.
    pub(super) fn open(reference: &RegistryReference, options: &PullOptions) -> Result<Self> {
        let existed = match fs::symlink_metadata(&options.destination) {
            Ok(metadata) => {
                ensure!(
                    metadata.file_type().is_dir(),
                    "OCI pull state must be a non-symlink directory"
                );
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("reading OCI pull-state destination"),
        };
        if !existed {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(&options.destination).with_context(|| {
                format!(
                    "creating OCI pull state at {}",
                    options.destination.display()
                )
            })?;
        }
        let descriptor = rustix::fs::open(
            &options.destination,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .context("opening private OCI pull-state directory")?;
        let root = File::from(descriptor);

        let identity = format!(
            "{PULL_STATE_SCHEMA}\nauthority={}\nrepository={}\nreference={}\nplatform={}\n",
            reference.authority(),
            reference.repository(),
            reference.manifest_reference(),
            options.platform
        );
        match open_regular_at(&root, ".aos-oci-pull-state", false)? {
            Some(marker) => {
                ensure!(
                    marker.metadata()?.len() <= 4096,
                    "OCI pull-state marker is oversized"
                );
                let mut bytes = Vec::new();
                marker.take(4097).read_to_end(&mut bytes)?;
                ensure!(bytes.len() <= 4096, "OCI pull-state marker grew oversized");
                ensure!(
                    bytes == identity.as_bytes(),
                    "OCI pull state belongs to a different reference or platform"
                );
            }
            None if existed => bail!("existing OCI pull-state directory is not owned by AOS"),
            None => atomic_write_at(&root, ".aos-oci-pull-state", identity.as_bytes())?,
        }
        rustix::fs::fchmod(
            &root,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR | rustix::fs::Mode::XUSR,
        )
        .context("setting private OCI pull-state directory mode")?;
        let blobs = open_or_create_directory(&root, "blobs")?;
        let blobs = open_or_create_directory(&blobs, "sha256")?;
        Ok(Self {
            root: Arc::new(root),
            blobs: Arc::new(blobs),
        })
    }

    pub(super) async fn open_blob(&self, name: String, create: bool) -> Result<Option<File>> {
        let blobs = Arc::clone(&self.blobs);
        tokio::task::spawn_blocking(move || open_regular_at(&blobs, &name, create))
            .await
            .context("OCI blob open task panicked")?
    }

    pub(super) async fn remove_blob(&self, name: String) -> Result<()> {
        let blobs = Arc::clone(&self.blobs);
        tokio::task::spawn_blocking(move || {
            rustix::fs::unlinkat(&*blobs, &name, rustix::fs::AtFlags::empty())
                .context("removing invalid OCI blob")
        })
        .await
        .context("OCI blob removal task panicked")?
    }

    pub(super) async fn promote_blob(&self, partial: String, final_name: String) -> Result<()> {
        let blobs = Arc::clone(&self.blobs);
        tokio::task::spawn_blocking(move || {
            rustix::fs::renameat(&*blobs, &partial, &*blobs, &final_name)
                .context("promoting verified OCI blob")?;
            rustix::fs::fsync(&*blobs).context("syncing OCI blobs directory")
        })
        .await
        .context("OCI blob promotion task panicked")?
    }

    pub(super) fn store_exact_blob(&self, descriptor: &Descriptor, bytes: &[u8]) -> Result<()> {
        descriptor.verify(bytes)?;
        let name = descriptor.digest.encoded();
        if let Some(mut file) = open_regular_at(&self.blobs, &name, false)? {
            return verify_regular_file(&mut file, descriptor);
        }
        atomic_write_at(&self.blobs, &name, bytes)
    }

    pub(super) fn atomic_root_write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        atomic_write_at(&self.root, name, bytes)
    }
}

pub(super) async fn verify_regular_file_blocking(
    mut file: File,
    descriptor: Descriptor,
) -> Result<(File, Result<()>)> {
    tokio::task::spawn_blocking(move || {
        let outcome = verify_regular_file(&mut file, &descriptor);
        (file, outcome)
    })
    .await
    .context("OCI blob verification task panicked")
}

fn open_or_create_directory(directory: &File, name: &str) -> Result<File> {
    match rustix::fs::mkdirat(
        directory,
        name,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR | rustix::fs::Mode::XUSR,
    ) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error).context("creating OCI pull-state directory"),
    }
    let descriptor = rustix::fs::openat(
        directory,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .context("opening OCI pull-state directory")?;
    Ok(File::from(descriptor))
}

fn open_regular_at(directory: &File, name: &str, create: bool) -> Result<Option<File>> {
    ensure!(
        !name.is_empty() && !name.contains('/'),
        "OCI pull-state file name must be one component"
    );
    let mut flags =
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW;
    if create {
        flags |= rustix::fs::OFlags::CREATE;
    }
    let descriptor = match rustix::fs::openat(
        directory,
        name,
        flags,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
        Err(error) => return Err(error).context("opening OCI pull-state file without links"),
    };
    let file = File::from(descriptor);
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "OCI pull-state entry is not a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(
            metadata.nlink() == 1,
            "OCI pull-state files must not be hard-linked"
        );
    }
    Ok(Some(file))
}

fn atomic_write_at(directory: &File, name: &str, bytes: &[u8]) -> Result<()> {
    aos_fs::write_atomic_at(
        directory,
        OsStr::new(name),
        bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .context("persisting OCI pull-state file")
}

fn verify_regular_file(file: &mut File, descriptor: &Descriptor) -> Result<()> {
    let metadata = file.metadata()?;
    ensure!(metadata.len() == descriptor.size, "OCI blob size mismatch");
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = aos_core::io::Sha256Writer::sink();
    std::io::copy(file, &mut hasher).context("hashing OCI blob")?;
    let actual = Sha256Digest::from_bytes(*hasher.finalize_digest().as_bytes());
    ensure!(actual == descriptor.digest, "OCI blob digest mismatch");
    Ok(())
}
