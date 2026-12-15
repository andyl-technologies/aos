//! Descriptor-anchored file-opening, link pinning, and inode identity helpers
//! for verified image downloads.

use std::ffi::{OsStr, OsString};
use std::fs;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DestinationIdentity {
    len: u64,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    links: u64,
}

impl DestinationIdentity {
    #[cfg(unix)]
    pub(super) fn device_inode(self) -> (u64, u64) {
        (self.device, self.inode)
    }

    #[cfg(not(unix))]
    pub(super) fn device_inode(self) -> u64 {
        self.len
    }

    #[cfg(unix)]
    pub(super) fn single_link(self) -> bool {
        self.links == 1
    }

    #[cfg(not(unix))]
    pub(super) fn single_link(self) -> bool {
        true
    }

    #[cfg(unix)]
    pub(super) fn links(self) -> u64 {
        self.links
    }
}

#[cfg(target_os = "linux")]
pub(super) fn descriptor_link_at(directory: &fs::File, file: &fs::File) -> Result<OsString> {
    static NEXT_LINK: AtomicU64 = AtomicU64::new(0);

    let descriptor_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    for _ in 0..32 {
        let sequence = NEXT_LINK.fetch_add(1, Ordering::Relaxed);
        let staging_name = OsString::from(format!(
            ".aos-image-commit-{}-{sequence}",
            std::process::id()
        ));
        match rustix::fs::linkat(
            rustix::fs::CWD,
            descriptor_path.as_str(),
            directory,
            &staging_name,
            rustix::fs::AtFlags::SYMLINK_FOLLOW,
        ) {
            Ok(()) => return Ok(staging_name),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error)
                    .context("linking the verified image descriptor for finalization");
            }
        }
    }
    bail!("could not allocate a unique verified image finalization name")
}

#[cfg(target_vendor = "apple")]
pub(super) fn verified_named_link_at(
    directory: &fs::File,
    partial_name: &OsStr,
) -> Result<OsString> {
    static NEXT_LINK: AtomicU64 = AtomicU64::new(0);

    for _ in 0..32 {
        let sequence = NEXT_LINK.fetch_add(1, Ordering::Relaxed);
        let staging_name = OsString::from(format!(
            ".aos-image-commit-{}-{sequence}",
            std::process::id()
        ));
        match rustix::fs::linkat(
            directory,
            partial_name,
            directory,
            &staging_name,
            rustix::fs::AtFlags::empty(),
        ) {
            Ok(()) => return Ok(staging_name),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).context("pinning the verified image name for finalization");
            }
        }
    }
    bail!("could not allocate a unique verified image finalization name")
}

pub(super) fn destination_identity(metadata: &fs::Metadata) -> Result<DestinationIdentity> {
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!("download output must not be hard-linked");
    }
    Ok(destination_identity_allow_links(metadata))
}

pub(super) fn destination_identity_allow_links(metadata: &fs::Metadata) -> DestinationIdentity {
    DestinationIdentity {
        len: metadata.len(),
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        links: metadata.nlink(),
    }
}

/// Opens an existing regular file read-only inside `directory` without
/// following symlinks via [`aos_fs::open_regular_nofollow_at`].
///
/// When `require_single_link` is `true`, rejects hard-linked files
/// (`nlink() != 1`). Returns `Ok(None)` if the entry does not exist.
pub(super) fn open_regular_ro_at(
    directory: &fs::File,
    name: &OsStr,
    require_single_link: bool,
) -> Result<Option<fs::File>> {
    match aos_fs::open_regular_nofollow_at(directory, name, require_single_link) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(aos_fs::FsError::NotRegularFile) => {
            bail!("download output must be a regular non-symlink file");
        }
        Err(aos_fs::FsError::MultipleHardLinks { .. }) => {
            bail!("download output must not be hard-linked");
        }
        Err(error) => {
            let context = if require_single_link {
                "opening image output without symlink traversal"
            } else {
                "opening linked image output without symlink traversal"
            };
            Err(anyhow::Error::new(error).context(context))
        }
    }
}

/// Opens a regular file read-write inside `directory` without following
/// symlinks, enforcing the single-hard-link (`nlink() == 1`) security
/// invariant.
pub(super) fn open_regular_rw_at(
    directory: &fs::File,
    name: &OsStr,
    truncate: bool,
) -> Result<Option<fs::File>> {
    let mut flags = rustix::fs::OFlags::RDWR
        | rustix::fs::OFlags::CLOEXEC
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::NONBLOCK;
    if truncate {
        flags |= rustix::fs::OFlags::CREATE | rustix::fs::OFlags::TRUNC;
    }
    let descriptor = match rustix::fs::openat(
        directory,
        name,
        flags,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) if !truncate => return Ok(None),
        Err(error) => return Err(error).context("opening image output without symlink traversal"),
    };
    let file = fs::File::from(descriptor);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("download output must be a regular non-symlink file");
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!("download output must not be hard-linked");
    }
    Ok(Some(file))
}
