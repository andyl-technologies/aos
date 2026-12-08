//! Destination descriptor locking, atomic verified commit, and URL/digest
//! validation for downloaded system images.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::TransferProgress;
use aos_transfer::TransferSink;
use sha2::{Digest as _, Sha256};

use crate::error::CliError;

pub(super) struct SecureDestination {
    directory: fs::File,
    final_name: OsString,
    partial_name: OsString,
    identity_name: OsString,
    pub(super) file: Option<fs::File>,
    pub(super) hasher: Option<Sha256>,
    existing: u64,
    partial_identity: DestinationIdentity,
}

/// Replayable writer backed by an already-validated destination descriptor.
pub(super) struct SecureImageSink {
    file: Mutex<fs::File>,
    hasher: Mutex<Sha256>,
    expected_size: u64,
}

impl SecureImageSink {
    pub(super) fn sync_data(&self) -> Result<()> {
        self.file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?
            .sync_data()?;
        Ok(())
    }
}

impl TransferSink for SecureImageSink {
    fn position(&self) -> Result<u64> {
        Ok(self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?
            .metadata()?
            .len())
    }

    fn write(&self, bytes: &[u8]) -> Result<()> {
        let mut file = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?;
        let new_size = file
            .metadata()?
            .len()
            .checked_add(bytes.len() as u64)
            .context("image response byte count overflow")?;
        anyhow::ensure!(
            new_size <= self.expected_size,
            "image response exceeded the signed byte size"
        );
        let mut hasher = self
            .hasher
            .lock()
            .map_err(|_| anyhow::anyhow!("image hash lock was poisoned"))?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let written = file.write(remaining)?;
            if written == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            hasher.update(&remaining[..written]);
            remaining = &remaining[written..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?
            .flush()?;
        Ok(())
    }
}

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

impl SecureDestination {
    pub(super) fn open(output: &Path, restart: bool, progress: Option<&TransferProgress>) -> Result<Self> {
        let final_name = output
            .file_name()
            .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
            .context("image output must name a file")?
            .to_os_string();
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = fs::File::from(
            rustix::fs::open(
                parent,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("opening output directory {}", parent.display()))?,
        );
        let mut partial_name = OsString::from(".");
        partial_name.push(&final_name);
        partial_name.push(".aos-part");
        let mut identity_name = partial_name.clone();
        identity_name.push(".json");

        if open_regular_at(&directory, &final_name, false)?.is_some() {
            bail!(
                "final image destination already exists; remove it explicitly before downloading"
            );
        }
        let mut file = if restart {
            open_regular_at(&directory, &partial_name, true)?
                .context("creating resumable image output")?
        } else {
            match open_regular_at(&directory, &partial_name, false)? {
                Some(file) => file,
                None => open_regular_at(&directory, &partial_name, true)?
                    .context("creating resumable image output")?,
            }
        };
        let existing = file.metadata()?.len();
        let partial_identity = destination_identity(&file.metadata()?)?;
        let mut hasher = Sha256::new();
        if !restart {
            file.seek(SeekFrom::Start(0))?;
            let mut buffer = [0_u8; 128 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
                if let Some(progress) = progress {
                    progress.inc(count as u64);
                }
            }
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            directory,
            final_name,
            partial_name,
            identity_name,
            file: Some(file),
            hasher: Some(hasher),
            existing: if restart { 0 } else { existing },
            partial_identity,
        })
    }

    pub(super) fn existing_len(&self) -> u64 {
        self.existing
    }

    pub(super) fn take_sink(&mut self, expected_size: u64) -> Result<Arc<SecureImageSink>> {
        let file = self
            .file
            .as_ref()
            .context("image destination descriptor is unavailable")?
            .try_clone()
            .context("cloning image destination descriptor")?;
        let hasher = self
            .hasher
            .take()
            .context("image destination hash state is unavailable")?;
        Ok(Arc::new(SecureImageSink {
            file: Mutex::new(file),
            hasher: Mutex::new(hasher),
            expected_size,
        }))
    }

    pub(super) fn restore_sink(&mut self, sink: Arc<SecureImageSink>) -> Result<()> {
        let sink = Arc::try_unwrap(sink)
            .map_err(|_| anyhow::anyhow!("image transfer retained its destination sink"))?;
        self.hasher = Some(
            sink.hasher
                .into_inner()
                .map_err(|_| anyhow::anyhow!("image hash lock was poisoned"))?,
        );
        Ok(())
    }

    pub(super) fn sync_all(&self) -> Result<()> {
        self.file
            .as_ref()
            .context("image destination descriptor is unavailable")?
            .sync_all()?;
        Ok(())
    }

    pub(super) fn current_len(&self) -> Result<u64> {
        Ok(self
            .file
            .as_ref()
            .context("image destination descriptor is unavailable")?
            .metadata()?
            .len())
    }

    pub(super) fn final_sha256(&mut self) -> Result<String> {
        let digest = self
            .hasher
            .take()
            .context("image destination has already been verified")?
            .finalize();
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Clears invalid bytes through the retained descriptor for a clean retry.
    pub(super) fn restart(&mut self) -> Result<()> {
        let file = self
            .file
            .as_mut()
            .context("image destination descriptor is unavailable")?;
        let retained = destination_identity(&file.metadata()?)?;
        if retained.device_inode() != self.partial_identity.device_inode()
            || !retained.single_link()
        {
            bail!("resumable image output identity changed before restart");
        }
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.sync_data()?;
        self.hasher = Some(Sha256::new());
        self.existing = 0;
        self.partial_identity = destination_identity(&file.metadata()?)?;
        Ok(())
    }

    pub(super) fn commit(self) -> Result<()> {
        self.commit_with_hook(|| {})
    }

    #[cfg(target_os = "linux")]
    pub(super) fn commit_with_hook(mut self, after_descriptor_link: impl FnOnce()) -> Result<()> {
        let file = self
            .file
            .take()
            .context("image destination descriptor is unavailable")?;
        file.sync_all()?;
        let retained = destination_identity(&file.metadata()?)?;
        if retained.device_inode() != self.partial_identity.device_inode()
            || !retained.single_link()
        {
            bail!("resumable image output identity changed before finalization");
        }

        let staging_name = descriptor_link_at(&self.directory, &file)?;
        let result = (|| {
            let linked = open_regular_at_allow_links(&self.directory, &staging_name)?
                .context("verified image descriptor link disappeared before finalization")?;
            let linked_identity = destination_identity_allow_links(&linked.metadata()?);
            if linked_identity.device_inode() != retained.device_inode()
                || linked_identity.links != 2
            {
                bail!("verified image descriptor link has an unexpected identity");
            }

            after_descriptor_link();
            let named = open_regular_at_allow_links(&self.directory, &self.partial_name)?
                .context("resumable image output name changed during finalization")?;
            let named_identity = destination_identity_allow_links(&named.metadata()?);
            if named_identity.device_inode() != retained.device_inode() || named_identity.links != 2
            {
                bail!("resumable image output name changed during finalization");
            }
            rustix::fs::unlinkat(
                &self.directory,
                &self.partial_name,
                rustix::fs::AtFlags::empty(),
            )
            .context("removing the verified resumable image name")?;
            if destination_identity_allow_links(&file.metadata()?).links != 1 {
                bail!("verified image acquired an unexpected hard link");
            }
            if open_regular_at(&self.directory, &self.final_name, false)?.is_some() {
                bail!("final image destination appeared during download");
            }
            rustix::fs::renameat_with(
                &self.directory,
                &staging_name,
                &self.directory,
                &self.final_name,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .context("atomically finalizing verified image download")?;

            let installed = open_regular_at_allow_links(&self.directory, &self.final_name)?
                .context("final image destination disappeared after finalization")?;
            let installed_identity = destination_identity_allow_links(&installed.metadata()?);
            if installed_identity.device_inode() != retained.device_inode() {
                bail!("final image destination does not identify the verified descriptor");
            }
            if installed_identity.links != 1 {
                rustix::fs::unlinkat(
                    &self.directory,
                    &self.final_name,
                    rustix::fs::AtFlags::empty(),
                )
                .context("removing a hard-linked finalized image")?;
                bail!("final image acquired an unexpected hard link");
            }
            let _ = rustix::fs::unlinkat(
                &self.directory,
                &self.identity_name,
                rustix::fs::AtFlags::empty(),
            );
            Ok(())
        })();
        if result.is_err() {
            let _ =
                rustix::fs::unlinkat(&self.directory, &staging_name, rustix::fs::AtFlags::empty());
        }
        result?;
        rustix::fs::fsync(&self.directory).context("syncing image output directory")?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[cfg(target_vendor = "apple")]
    pub(super) fn commit_with_hook(mut self, after_verified_link: impl FnOnce()) -> Result<()> {
        let file = self
            .file
            .take()
            .context("image destination descriptor is unavailable")?;
        file.sync_all()?;
        let retained = destination_identity(&file.metadata()?)?;
        if retained.device_inode() != self.partial_identity.device_inode()
            || !retained.single_link()
        {
            bail!("resumable image output identity changed before finalization");
        }

        // Darwin has atomic RENAME_EXCL but no Linux-style AT_EMPTY_PATH link.
        // Pin the partial name with a hard link, then prove that link identifies
        // the already-verified open descriptor before it can become final.
        let staging_name = verified_named_link_at(&self.directory, &self.partial_name)?;
        let result = (|| {
            let linked = open_regular_at_allow_links(&self.directory, &staging_name)?
                .context("verified image link disappeared before finalization")?;
            let linked_identity = destination_identity_allow_links(&linked.metadata()?);
            let retained_identity = destination_identity_allow_links(&file.metadata()?);
            if linked_identity.device_inode() != retained.device_inode()
                || retained_identity.device_inode() != retained.device_inode()
                || linked_identity.links != 2
                || retained_identity.links != 2
            {
                bail!("verified image link does not identify the retained descriptor");
            }

            after_verified_link();
            let named = open_regular_at_allow_links(&self.directory, &self.partial_name)?
                .context("resumable image output name changed during finalization")?;
            let named_identity = destination_identity_allow_links(&named.metadata()?);
            if named_identity.device_inode() != retained.device_inode() || named_identity.links != 2
            {
                bail!("resumable image output name changed during finalization");
            }
            rustix::fs::unlinkat(
                &self.directory,
                &self.partial_name,
                rustix::fs::AtFlags::empty(),
            )
            .context("removing the verified resumable image name")?;
            if destination_identity_allow_links(&file.metadata()?).links != 1 {
                bail!("verified image acquired an unexpected hard link");
            }
            if open_regular_at(&self.directory, &self.final_name, false)?.is_some() {
                bail!("final image destination appeared during download");
            }
            rustix::fs::renameat_with(
                &self.directory,
                &staging_name,
                &self.directory,
                &self.final_name,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .context("atomically finalizing verified image download")?;

            let installed = open_regular_at_allow_links(&self.directory, &self.final_name)?
                .context("final image destination disappeared after finalization")?;
            let installed_identity = destination_identity_allow_links(&installed.metadata()?);
            if installed_identity.device_inode() != retained.device_inode() {
                bail!("final image destination does not identify the verified descriptor");
            }
            if installed_identity.links != 1 {
                rustix::fs::unlinkat(
                    &self.directory,
                    &self.final_name,
                    rustix::fs::AtFlags::empty(),
                )
                .context("removing a hard-linked finalized image")?;
                bail!("final image acquired an unexpected hard link");
            }
            let _ = rustix::fs::unlinkat(
                &self.directory,
                &self.identity_name,
                rustix::fs::AtFlags::empty(),
            );
            Ok(())
        })();
        if result.is_err() {
            let _ =
                rustix::fs::unlinkat(&self.directory, &staging_name, rustix::fs::AtFlags::empty());
        }
        result?;
        rustix::fs::fsync(&self.directory).context("syncing image output directory")?;
        Ok(())
    }

    #[cfg(all(not(target_os = "linux"), not(target_vendor = "apple")))]
    pub(super) fn commit_with_hook(self, _after_descriptor_link: impl FnOnce()) -> Result<()> {
        bail!("secure image finalization is unsupported on this operating system")
    }
}

#[cfg(target_os = "linux")]
fn descriptor_link_at(directory: &fs::File, file: &fs::File) -> Result<OsString> {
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
fn verified_named_link_at(directory: &fs::File, partial_name: &OsStr) -> Result<OsString> {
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

fn destination_identity(metadata: &fs::Metadata) -> Result<DestinationIdentity> {
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!("download output must not be hard-linked");
    }
    Ok(DestinationIdentity {
        len: metadata.len(),
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        links: metadata.nlink(),
    })
}

fn destination_identity_allow_links(metadata: &fs::Metadata) -> DestinationIdentity {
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

impl DestinationIdentity {
    #[cfg(unix)]
    fn device_inode(self) -> (u64, u64) {
        (self.device, self.inode)
    }

    #[cfg(not(unix))]
    fn device_inode(self) -> u64 {
        self.len
    }

    #[cfg(unix)]
    fn single_link(self) -> bool {
        self.links == 1
    }

    #[cfg(not(unix))]
    fn single_link(self) -> bool {
        true
    }
}

fn open_regular_at(directory: &fs::File, name: &OsStr, truncate: bool) -> Result<Option<fs::File>> {
    let mut flags =
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW;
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

fn open_regular_at_allow_links(directory: &fs::File, name: &OsStr) -> Result<Option<fs::File>> {
    let descriptor = match rustix::fs::openat(
        directory,
        name,
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => {
            return Err(error).context("opening linked image output without symlink traversal");
        }
    };
    let file = fs::File::from(descriptor);
    if !file.metadata()?.is_file() {
        bail!("download output must be a regular non-symlink file");
    }
    Ok(Some(file))
}

pub(super) fn validate_filename(filename: &str) -> Result<()> {
    if filename.is_empty()
        || filename.len() > 128
        || !filename.is_ascii()
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !filename
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || filename.contains("..")
    {
        bail!("Hub returned an unsafe image filename");
    }
    Ok(())
}

pub(super) fn validate_sha256(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("Hub returned an invalid image SHA-256");
    }
    Ok(())
}

pub(super) fn validate_download_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("Hub returned an invalid image download URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("Hub returned an unsafe image download URL");
    }
    Ok(url)
}

pub(super) fn validate_cache_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("Hub returned an invalid image cache URL")?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    };
    if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Hub returned an unsafe image cache URL");
    }
    Ok(url)
}

pub(super) fn same_origin(left: &reqwest::Url, right: &reqwest::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

pub(super) fn reject_insecure_bearer(hub: &str, token: Option<&str>) -> Result<()> {
    let url = reqwest::Url::parse(hub)
        .map_err(|err| CliError::invalid_argument(format!("invalid Hub URL '{hub}': {err}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(CliError::invalid_argument(format!(
            "invalid Hub URL '{hub}': expected an http(s) URL with a host"
        )));
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    };
    if token.is_some() && url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(CliError::invalid_argument(
            "refusing to send an image bearer token over non-HTTPS, non-loopback Hub transport",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_sha256_accepts_lowercase_hex_and_rejects_malformed() {
        assert!(validate_sha256(&"a".repeat(64)).is_ok());
        assert!(validate_sha256(&"0123456789abcdef".repeat(4)).is_ok());
        assert!(validate_sha256(&"A".repeat(64)).is_err());
        assert!(validate_sha256(&"a".repeat(63)).is_err());
        assert!(validate_sha256(&"a".repeat(65)).is_err());
        assert!(validate_sha256(&format!("{}g", "a".repeat(63))).is_err());
    }

    #[test]
    fn validate_cache_url_enforces_https_or_loopback_and_rejects_query_or_creds() {
        assert!(validate_cache_url("https://cache.example/aos").is_ok());
        assert!(validate_cache_url("http://127.0.0.1:8080/cache").is_ok());
        assert!(validate_cache_url("http://[::1]:8080/cache").is_ok());

        assert!(validate_cache_url("http://cache.example/aos").is_err());
        assert!(validate_cache_url("https://user:pass@cache.example/aos").is_err());
        assert!(validate_cache_url("https://cache.example/aos?sig=1").is_err());
        assert!(validate_cache_url("https://cache.example/aos#frag").is_err());
        assert!(validate_cache_url("file:///tmp/cache").is_err());
    }

    #[test]
    fn reject_insecure_bearer_blocks_plaintext_remote_tokens_only() {
        assert!(reject_insecure_bearer("https://hub.example", Some("tok")).is_ok());
        assert!(reject_insecure_bearer("http://127.0.0.1:8080", Some("tok")).is_ok());
        assert!(reject_insecure_bearer("http://[::1]:8080", Some("tok")).is_ok());
        assert!(reject_insecure_bearer("http://hub.example", None).is_ok());

        assert!(reject_insecure_bearer("http://hub.example", Some("tok")).is_err());
        assert!(reject_insecure_bearer("ftp://hub.example", None).is_err());
        assert!(reject_insecure_bearer("not a url", Some("tok")).is_err());
    }

    #[test]
    fn secure_image_sink_enforces_signed_size_ceiling_and_tracks_hash() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = dir.path().join("aos-server.qcow2");
        let mut dest = SecureDestination::open(&output, true, None)?;
        let sink = dest.take_sink(5)?;

        sink.write(b"abc")?;
        assert_eq!(sink.position()?, 3);
        // Exceeding expected_size must fail before mutating the file.
        assert!(sink.write(b"def").is_err());
        assert_eq!(sink.position()?, 3);

        sink.write(b"de")?;
        sink.flush()?;
        sink.sync_data()?;
        dest.restore_sink(sink)?;

        let expected_hash = format!("{:x}", Sha256::digest(b"abcde"));
        assert_eq!(dest.current_len()?, 5);
        assert_eq!(dest.final_sha256()?, expected_hash);
        Ok(())
    }
}

