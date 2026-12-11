//! Exclusive state-root lock and durable repository identity ownership.
//!
//! [`CampaignStateOwner`] acquires an exclusive advisory lock over the
//! operator-owned state directory via [`aos_fs::FileLock`] and persists the
//! repository transfer identity atomically via [`aos_fs::write_new`].

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use aos_fs::FileLock;
use crucible_campaign::CampaignHash;
use rustix::fs::{Mode, OFlags};

use super::config::{OBJECT_DIRECTORY, REF_DIRECTORY};
use super::deployment_files::{
    io_error, prepare_subdirectory, require_same_file, revalidate_state_path,
    validate_secure_directory,
};
use super::error::CampaignLocalServiceError;

pub(super) const STATE_LOCK_FILE: &str = ".crucible-campaign-repository.lock";
pub(super) const STATE_IDENTITY_FILE: &str = ".crucible-campaign-repository.identity";
pub(super) const STATE_IDENTITY_STAGING_FILE: &str =
    ".crucible-campaign-repository.identity.staging";
const STATE_IDENTITY_MAGIC: &[u8; 8] = b"CRUCRID1";
const STATE_IDENTITY_BYTES: usize = STATE_IDENTITY_MAGIC.len() + 32 + 32;

/// Exclusive lifetime owner of the local campaign state directory and lock.
pub(super) struct CampaignStateOwner {
    // Dropped first so `FileLock` explicitly executes `flock(LOCK_UN)` before
    // the state-root directory descriptor closes.
    _lock: FileLock,
    _root: File,
    root_path: PathBuf,
    transfer_identity: String,
}

impl CampaignStateOwner {
    /// Authenticates the state directory, acquires the exclusive lock, and
    /// loads or initializes the durable repository transfer identity.
    pub(super) fn open(
        path: &Path,
        user_id: u32,
        group_id: u32,
        prepare_local_repository: bool,
    ) -> Result<Self, CampaignLocalServiceError> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|source| io_error("stat-state-directory", path, source))?;
        validate_secure_directory(&metadata, user_id, group_id)
            .map_err(|()| CampaignLocalServiceError::InvalidStateDirectory)?;
        let root =
            File::open(path).map_err(|source| io_error("open-state-directory", path, source))?;
        require_same_file(&root, &metadata, path, "state-directory")?;

        let lock_path = path.join(STATE_LOCK_FILE);
        let lock_file: File = rustix::fs::open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|source| {
            io_error(
                "open-state-lock",
                &lock_path,
                io::Error::from_raw_os_error(source.raw_os_error()),
            )
        })?
        .into();
        let lock_metadata = lock_file
            .metadata()
            .map_err(|source| io_error("stat-state-lock", &lock_path, source))?;
        if !lock_metadata.is_file()
            || lock_metadata.uid() != user_id
            || lock_metadata.gid() != group_id
        {
            return Err(CampaignLocalServiceError::InvalidStateLock);
        }
        rustix::fs::fchmod(&lock_file, Mode::RUSR | Mode::WUSR).map_err(|source| {
            io_error(
                "set-state-lock-mode",
                &lock_path,
                io::Error::from_raw_os_error(source.raw_os_error()),
            )
        })?;
        if lock_file
            .metadata()
            .map_err(|source| io_error("restat-state-lock", &lock_path, source))?
            .mode()
            & 0o777
            != 0o600
        {
            return Err(CampaignLocalServiceError::InvalidStateLock);
        }

        let lock = FileLock::try_lock_exclusive(lock_file).map_err(|error| {
            let io_err = crate::anchored_fs::fs_error_to_io(error);
            if io_err.kind() == io::ErrorKind::WouldBlock {
                CampaignLocalServiceError::StateInUse
            } else {
                io_error("lock-state-directory", &lock_path, io_err)
            }
        })?;
        revalidate_state_path(&root, &metadata, path, user_id, group_id)?;

        let transfer_identity = load_or_create_state_identity(path, user_id, group_id)?;
        revalidate_state_path(&root, &metadata, path, user_id, group_id)?;

        if prepare_local_repository {
            prepare_subdirectory(path, OBJECT_DIRECTORY, user_id, group_id)?;
            prepare_subdirectory(path, REF_DIRECTORY, user_id, group_id)?;
            revalidate_state_path(&root, &metadata, path, user_id, group_id)?;
        }
        root.sync_all()
            .map_err(|source| io_error("sync-state-directory", path, source))?;

        Ok(Self {
            _lock: lock,
            _root: root,
            root_path: path.to_owned(),
            transfer_identity,
        })
    }

    pub(super) fn transfer_identity(&self) -> &str {
        &self.transfer_identity
    }

    pub(super) fn debug_session_inventory_path(&self) -> PathBuf {
        self.root_path.join("debug-sessions.v1")
    }

    #[cfg(test)]
    pub(super) fn lock_file(&self) -> &File {
        self._lock.file()
    }
}

fn load_or_create_state_identity(
    root: &Path,
    user_id: u32,
    group_id: u32,
) -> Result<String, CampaignLocalServiceError> {
    let path = root.join(STATE_IDENTITY_FILE);
    let file = match rustix::fs::open(
        &path,
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(file) => File::from(file),
        Err(rustix::io::Errno::NOENT) => {
            cleanup_state_identity_staging(root, user_id, group_id)?;
            let instance = aos_crypto::nonce::try_random_bytes::<32>().map_err(|error| {
                io_error(
                    "read-state-identity-randomness",
                    &path,
                    io::Error::other(error),
                )
            })?;

            let mut bytes = Vec::with_capacity(STATE_IDENTITY_BYTES);
            bytes.extend_from_slice(STATE_IDENTITY_MAGIC);
            bytes.extend_from_slice(&instance);
            let checksum = CampaignHash::derive("crucible.campaign.state-identity.v1", &bytes);
            bytes.extend_from_slice(&checksum.as_bytes());

            aos_fs::write_new(&path, &bytes, 0o600).map_err(|error| {
                io_error(
                    "publish-state-identity",
                    &path,
                    crate::anchored_fs::fs_error_to_io(error),
                )
            })?;

            rustix::fs::open(
                &path,
                OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|source| {
                io_error(
                    "reopen-state-identity",
                    &path,
                    io::Error::from_raw_os_error(source.raw_os_error()),
                )
            })?
        }
        Err(source) => {
            return Err(io_error(
                "open-state-identity",
                &path,
                io::Error::from_raw_os_error(source.raw_os_error()),
            ));
        }
    };

    let metadata = file
        .metadata()
        .map_err(|source| io_error("stat-state-identity", &path, source))?;
    if !metadata.is_file()
        || metadata.uid() != user_id
        || metadata.gid() != group_id
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() != STATE_IDENTITY_BYTES as u64
    {
        return Err(CampaignLocalServiceError::InvalidStateIdentity);
    }
    let mut bytes = [0_u8; STATE_IDENTITY_BYTES];
    (&file)
        .read_exact(&mut bytes)
        .map_err(|source| io_error("read-state-identity", &path, source))?;
    if &bytes[..STATE_IDENTITY_MAGIC.len()] != STATE_IDENTITY_MAGIC {
        return Err(CampaignLocalServiceError::InvalidStateIdentity);
    }
    let payload_end = STATE_IDENTITY_MAGIC.len() + 32;
    let expected =
        CampaignHash::derive("crucible.campaign.state-identity.v1", &bytes[..payload_end]);
    if bytes[payload_end..] != expected.as_bytes()[..] {
        return Err(CampaignLocalServiceError::InvalidStateIdentity);
    }
    let instance = &bytes[STATE_IDENTITY_MAGIC.len()..payload_end];
    Ok(CampaignHash::derive("crucible.campaign.transfer-endpoint.v1", instance).to_hex())
}

fn cleanup_state_identity_staging(
    root: &Path,
    user_id: u32,
    group_id: u32,
) -> Result<(), CampaignLocalServiceError> {
    let staging = root.join(STATE_IDENTITY_STAGING_FILE);
    let metadata = match fs::symlink_metadata(&staging) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(io_error("stat-state-identity-staging", &staging, source)),
    };
    if !metadata.is_file()
        || metadata.uid() != user_id
        || metadata.gid() != group_id
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(CampaignLocalServiceError::InvalidStateIdentity);
    }
    fs::remove_file(&staging)
        .map_err(|source| io_error("remove-state-identity-staging", &staging, source))
}
