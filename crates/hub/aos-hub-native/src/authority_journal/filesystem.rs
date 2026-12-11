//! Private per-authority file coordinates and SQLite WAL/sidecar namespace checks.

use std::fs::{self, Metadata, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, ensure};

use super::HubDataBoundary;

/// Suffix of the single-use clean-shutdown attestation sidecar.
pub(super) const CLEAN_SHUTDOWN_SUFFIX: &str = ".clean-shutdown";

/// Suffix of the explicit operator journal-rebind sidecar.
pub(super) const REBIND_SUFFIX: &str = ".rebind";

/// Suffix of the durable namespace-used marker created on first initialization
/// so `Install` refuses a reused authority namespace even at generation 1 (`AUTH-5`).
pub(super) const NAMESPACE_USED_SUFFIX: &str = ".namespace-used";

/// Suffix of the durable append-only ledger-receipt journal persisted alongside
/// the private issuer SQLite database (`AUTH-11`).
pub(super) const LEDGER_RECEIPTS_SUFFIX: &str = ".ledger-receipts";

/// Pinned open-file identity; no journal contents or current head are cached.
#[derive(Debug, Clone)]
pub(super) struct PrivateFile {
    pub(super) path: PathBuf,
    device: u64,
    inode: u64,
    parent_device: u64,
    parent_inode: u64,
}

impl PrivateFile {
    pub(super) fn recovery_identity(&self) -> super::recovery::ClockRecoveryFile {
        super::recovery::ClockRecoveryFile {
            device: self.device.to_string(),
            inode: self.inode.to_string(),
            parent_device: self.parent_device.to_string(),
            parent_inode: self.parent_inode.to_string(),
        }
    }

    // The open descriptor owns the flock until the clock/service or explicit
    // operator operation ends. No sidecar or path-only lock can substitute.
    pub(super) fn lock_exclusive(&self) -> Result<aos_fs::FileLock> {
        self.validate_current()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&self.path)?;
        let metadata = file.metadata()?;
        private_regular_file(&metadata)?;
        ensure!(
            metadata.dev() == self.device && metadata.ino() == self.inode,
            "issuer journal lock file was replaced"
        );
        let lock = aos_fs::FileLock::try_lock_exclusive(file)
            .context("unresolved clock session: issuer or operator holds the journal inode lock")?;
        self.validate_current()?;
        Ok(lock)
    }

    pub(super) fn create_new(path: &Path, boundary: &HubDataBoundary) -> Result<Self> {
        validate_location(path, boundary)?;
        let marker = namespace_used_path(path);
        match fs::symlink_metadata(&marker) {
            Ok(_) => {
                anyhow::bail!("cannot install fresh issuer journal into an already-used namespace")
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        validate_namespace(path, true)?;
        validate_sidecars(path, true)?;
        let mut marker_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&marker)
            .context("persisting durable authority namespace-used marker")?;
        marker_file.write_all(b"namespace-used-v1\n")?;
        marker_file.sync_all()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(path)
            .context("creating new private issuer journal")?;
        file.sync_all()?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Self::capture(path)
    }

    /// Loads all durably retained signed ledger receipts from the owner-private
    /// `.ledger-receipts` sidecar, or returns an empty map when absent (`AUTH-11`).
    pub(super) fn load_ledger_receipts(
        &self,
    ) -> Result<
        std::collections::BTreeMap<
            i64,
            aos_hub_db::storage_authority::control::SignedLedgerReceipt,
        >,
    > {
        self.validate_current()?;
        let path = ledger_receipts_path(&self.path);
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(std::collections::BTreeMap::new());
            }
            Err(error) => return Err(error.into()),
        };
        private_regular_file(&file.metadata()?)?;
        let bytes = std::io::read_to_string(file)?;
        if bytes.trim().is_empty() {
            return Ok(std::collections::BTreeMap::new());
        }
        let receipts: std::collections::BTreeMap<
            i64,
            aos_hub_db::storage_authority::control::SignedLedgerReceipt,
        > = serde_json::from_str(&bytes).context("decoding durable issuer ledger receipts")?;
        Ok(receipts)
    }

    /// Durably appends and fsyncs one verified [`SignedLedgerReceipt`] into the
    /// owner-private `.ledger-receipts` sidecar (`AUTH-11`), refusing any
    /// conflicting receipt for the same generation.
    pub(super) fn record_ledger_receipt(
        &self,
        receipt: &aos_hub_db::storage_authority::control::SignedLedgerReceipt,
    ) -> Result<String> {
        let mut receipts = self.load_ledger_receipts()?;
        let generation = receipt.receipt.generation;
        if let Some(existing) = receipts.get(&generation) {
            ensure!(
                existing == receipt,
                "durable ledger receipt for generation {generation} conflicts with previously recorded receipt"
            );
            return aos_hub_db::storage_authority::canonical_digest(existing);
        }
        receipts.insert(generation, receipt.clone());
        let encoded = serde_json::to_vec(&receipts)?;
        let path = ledger_receipts_path(&self.path);
        let existed = fs::symlink_metadata(&path).is_ok();
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .context("opening durable issuer ledger receipts sidecar")?;
        private_regular_file(&file.metadata()?)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        if !existed
            && let Some(parent) = self.path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        aos_hub_db::storage_authority::canonical_digest(receipt)
    }

    pub(super) fn existing(path: &Path, boundary: &HubDataBoundary) -> Result<Self> {
        validate_location(path, boundary)?;
        Self::capture(path)
    }

    fn capture(path: &Path) -> Result<Self> {
        let parent = path.parent().context("issuer journal requires a parent")?;
        let metadata = fs::symlink_metadata(path).context("opening existing issuer journal")?;
        private_regular_file(&metadata)?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        private_directory(&parent_metadata)?;
        validate_namespace(path, false)?;
        validate_sidecars(path, false)?;
        Ok(Self {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
        })
    }

    pub(super) fn validate_current(&self) -> Result<()> {
        let metadata = fs::symlink_metadata(&self.path)?;
        private_regular_file(&metadata)?;
        ensure!(
            metadata.dev() == self.device && metadata.ino() == self.inode,
            "issuer journal file was replaced"
        );
        let parent = self
            .path
            .parent()
            .context("issuer journal requires a parent")?;
        ensure!(
            fs::canonicalize(parent)? == parent,
            "issuer journal ancestry changed or traverses symlinks"
        );
        let metadata = fs::symlink_metadata(parent)?;
        private_directory(&metadata)?;
        ensure!(
            metadata.dev() == self.parent_device && metadata.ino() == self.parent_inode,
            "issuer journal directory was replaced"
        );
        validate_namespace(&self.path, false)?;
        validate_sidecars(&self.path, false)
    }

    pub(super) fn sidecar_path(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }

    pub(super) fn read_private_sidecar(
        &self,
        suffix: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let path = self.sidecar_path(suffix);
        aos_fs::read_regular_optional(
            &path,
            aos_fs::RegularReadOptions::nofollow(max_bytes)
                .require_private()
                .require_single_link(),
        )
        .map_err(|error| match error {
            aos_fs::FsError::ExceedsLimit { .. } => {
                anyhow::anyhow!("issuer sidecar exceeds size bound")
            }
            aos_fs::FsError::NotRegularFile
            | aos_fs::FsError::MultipleHardLinks { .. }
            | aos_fs::FsError::UnsafeCustody { .. } => {
                anyhow::anyhow!("issuer journal must be owner-private unlinked regular file")
            }
            other => anyhow::Error::new(other),
        })
    }

    pub(super) fn write_private_sidecar(&self, suffix: &str, bytes: &[u8]) -> Result<()> {
        self.validate_current()?;
        let path = self.sidecar_path(suffix);
        let parent = self
            .path
            .parent()
            .context("issuer journal requires parent")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)?;
        let metadata = file.metadata()?;
        private_regular_file(&metadata)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::DIRECTORY).bits() as i32,
            )
            .open(parent)?
            .sync_all()?;
        Ok(())
    }

    pub(super) fn remove_private_sidecar(&self, suffix: &str) -> Result<()> {
        let path = self.sidecar_path(suffix);
        let parent = self
            .path
            .parent()
            .context("issuer journal requires parent")?;
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::DIRECTORY).bits() as i32,
            )
            .open(parent)?
            .sync_all()?;
        Ok(())
    }

    pub(super) fn sync_installation(&self) -> Result<()> {
        self.validate_current()?;
        OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&self.path)?
            .sync_all()?;
        OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::DIRECTORY).bits() as i32,
            )
            .open(
                self.path
                    .parent()
                    .context("issuer journal requires parent")?,
            )?
            .sync_all()?;
        self.validate_current()
    }
}

fn validate_location(path: &Path, boundary: &HubDataBoundary) -> Result<()> {
    absolute_normal(path)?;
    absolute_normal(&boundary.hub_root)?;
    let _ = aos_fs::open_private_parent(path, aos_fs::CustodyPolicy::user_private()).context(
        "issuer journal parent must be an owner-private directory without symlink ancestors",
    )?;
    let hub_root = resolved_boundary(&boundary.hub_root)?;
    ensure!(
        !path.starts_with(&hub_root),
        "issuer journal must be outside Hub data root"
    );
    if let Some(sqlite_file) = &boundary.hub_sqlite_file {
        absolute_normal(sqlite_file)?;
        ensure!(
            path != resolved_boundary(sqlite_file)?,
            "issuer journal must not be Hub SQL"
        );
    }
    Ok(())
}

fn absolute_normal(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path.file_name().is_some()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "issuer paths must be explicit absolute normalized paths"
    );
    Ok(())
}

// A separate authority process need not mount Hub data; resolve any existing
// ancestor without creating or opening the excluded Hub file/database.
fn resolved_boundary(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path;
    let mut suffix = Vec::new();
    while !ancestor.try_exists()? {
        suffix.push(
            ancestor
                .file_name()
                .context("missing boundary ancestor")?
                .to_owned(),
        );
        ancestor = ancestor.parent().context("missing boundary parent")?;
    }
    let mut resolved = fs::canonicalize(ancestor)?;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn private_directory(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o7777 == 0o700,
        "issuer journal parent must be owner-private directory"
    );
    Ok(())
}

fn private_regular_file(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1,
        "issuer journal must be owner-private unlinked regular file"
    );
    Ok(())
}

fn namespace_used_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(NAMESPACE_USED_SUFFIX);
    PathBuf::from(name)
}

pub(super) fn ledger_receipts_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(LEDGER_RECEIPTS_SUFFIX);
    PathBuf::from(name)
}

fn validate_sidecars(path: &Path, initializing: bool) -> Result<()> {
    for suffix in [
        "-journal",
        "-wal",
        "-shm",
        CLEAN_SHUTDOWN_SUFFIX,
        REBIND_SUFFIX,
        NAMESPACE_USED_SUFFIX,
        LEDGER_RECEIPTS_SUFFIX,
    ] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let sidecar = PathBuf::from(name);
        match fs::symlink_metadata(&sidecar) {
            Ok(metadata) => {
                ensure!(!initializing, "unexpected issuer journal sidecar");
                private_regular_file(&metadata)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

// One authority owns the entire parent directory. This prevents a second
// installation from using another authority's reserved SQLite or control sidecars.
fn validate_namespace(path: &Path, initializing: bool) -> Result<()> {
    let parent = path.parent().context("issuer journal requires parent")?;
    let filename = path
        .file_name()
        .context("issuer journal requires filename")?;
    let allowed: Vec<std::ffi::OsString> = [
        "",
        "-journal",
        "-wal",
        "-shm",
        CLEAN_SHUTDOWN_SUFFIX,
        REBIND_SUFFIX,
        NAMESPACE_USED_SUFFIX,
        LEDGER_RECEIPTS_SUFFIX,
    ]
    .into_iter()
    .map(|suffix| {
        let mut name = filename.to_owned();
        name.push(suffix);
        name
    })
    .collect();
    for entry in fs::read_dir(parent)? {
        let name = entry?.file_name();
        ensure!(
            !initializing && allowed.iter().any(|candidate| candidate == &name),
            "issuer journal requires a dedicated private directory"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn namespace_used_marker_persists_and_blocks_reinstallation_after_journal_removal() {
        let dir = tempfile::tempdir().unwrap();
        let hub_root = dir.path().join("hub-data");
        let auth_dir = dir.path().join("authority");
        fs::create_dir_all(&hub_root).unwrap();
        fs::create_dir_all(&auth_dir).unwrap();
        fs::set_permissions(&auth_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let boundary = HubDataBoundary {
            hub_root,
            hub_sqlite_file: None,
        };
        let journal_path = auth_dir.join("issuer.sqlite");

        let created = PrivateFile::create_new(&journal_path, &boundary).unwrap();
        assert_eq!(created.path, journal_path);
        assert!(namespace_used_path(&journal_path).is_file());

        // Existing journal opens cleanly with the `.namespace-used` sidecar present.
        assert!(PrivateFile::existing(&journal_path, &boundary).is_ok());

        // Removing the journal file while the durable `.namespace-used` marker
        // remains MUST still refuse a fresh `create_new` installation (`AUTH-5`).
        fs::remove_file(&journal_path).unwrap();
        let err = PrivateFile::create_new(&journal_path, &boundary).unwrap_err();
        assert!(
            err.to_string().contains("already-used namespace"),
            "unexpected error: {err:#}"
        );
    }
}
