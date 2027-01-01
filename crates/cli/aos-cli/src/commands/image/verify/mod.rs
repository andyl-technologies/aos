//! Destination descriptor locking, atomic verified commit, and URL/digest
//! validation for downloaded system images.

mod fd;
mod validation;

pub(super) use validation::{
    hub_allows_bearer_transport, reject_insecure_bearer, same_origin, validate_cache_url,
    validate_download_url, validate_filename, validate_sha256,
};

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::TransferProgress;
use aos_transfer::TransferSink;
use sha2::{Digest as _, Sha256};

#[cfg(target_os = "linux")]
use self::fd::descriptor_link_at;
#[cfg(target_vendor = "apple")]
use self::fd::verified_named_link_at;
use self::fd::{
    DestinationIdentity, destination_identity, destination_identity_allow_links,
    open_regular_ro_at, open_regular_rw_at,
};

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

impl SecureDestination {
    pub(super) fn open(
        output: &Path,
        restart: bool,
        progress: Option<&TransferProgress>,
    ) -> Result<Self> {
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

        if open_regular_ro_at(&directory, &final_name, true)?.is_some() {
            bail!(
                "final image destination already exists; remove it explicitly before downloading"
            );
        }
        let mut file = if restart {
            open_regular_rw_at(&directory, &partial_name, true)?
                .context("creating resumable image output")?
        } else {
            match open_regular_rw_at(&directory, &partial_name, false)? {
                Some(file) => file,
                None => open_regular_rw_at(&directory, &partial_name, true)?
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
        let result =
            self.finalize_pinned_link(&file, retained, &staging_name, after_descriptor_link, false);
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
        let result =
            self.finalize_pinned_link(&file, retained, &staging_name, after_verified_link, true);
        if result.is_err() {
            let _ =
                rustix::fs::unlinkat(&self.directory, &staging_name, rustix::fs::AtFlags::empty());
        }
        result?;
        rustix::fs::fsync(&self.directory).context("syncing image output directory")?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    fn finalize_pinned_link(
        &self,
        file: &fs::File,
        retained: DestinationIdentity,
        staging_name: &OsStr,
        after_pin: impl FnOnce(),
        recheck_retained_link_count: bool,
    ) -> Result<()> {
        let linked = open_regular_ro_at(&self.directory, staging_name, false)?
            .context("verified image descriptor link disappeared before finalization")?;
        let linked_identity = destination_identity_allow_links(&linked.metadata()?);
        if linked_identity.device_inode() != retained.device_inode() || linked_identity.links() != 2
        {
            bail!("verified image descriptor link has an unexpected identity");
        }
        if recheck_retained_link_count {
            let retained_identity = destination_identity_allow_links(&file.metadata()?);
            if retained_identity.device_inode() != retained.device_inode()
                || retained_identity.links() != 2
            {
                bail!("verified image link does not identify the retained descriptor");
            }
        }

        after_pin();
        let named = open_regular_ro_at(&self.directory, &self.partial_name, false)?
            .context("resumable image output name changed during finalization")?;
        let named_identity = destination_identity_allow_links(&named.metadata()?);
        if named_identity.device_inode() != retained.device_inode() || named_identity.links() != 2 {
            bail!("resumable image output name changed during finalization");
        }
        rustix::fs::unlinkat(
            &self.directory,
            &self.partial_name,
            rustix::fs::AtFlags::empty(),
        )
        .context("removing the verified resumable image name")?;
        if destination_identity_allow_links(&file.metadata()?).links() != 1 {
            bail!("verified image acquired an unexpected hard link");
        }
        if open_regular_ro_at(&self.directory, &self.final_name, true)?.is_some() {
            bail!("final image destination appeared during download");
        }
        rustix::fs::renameat_with(
            &self.directory,
            staging_name,
            &self.directory,
            &self.final_name,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .context("atomically finalizing verified image download")?;

        let installed = open_regular_ro_at(&self.directory, &self.final_name, false)?
            .context("final image destination disappeared after finalization")?;
        let installed_identity = destination_identity_allow_links(&installed.metadata()?);
        if installed_identity.device_inode() != retained.device_inode() {
            bail!("final image destination does not identify the verified descriptor");
        }
        if installed_identity.links() != 1 {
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
    }

    #[cfg(all(not(target_os = "linux"), not(target_vendor = "apple")))]
    pub(super) fn commit_with_hook(self, _after_descriptor_link: impl FnOnce()) -> Result<()> {
        bail!("secure image finalization is unsupported on this operating system")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
