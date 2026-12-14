//! Low-level atomic, bounded, no-follow filesystem I/O for maintenance state.
//!
//! Enforces private directory permissions (`0700`), private file modes (`0600`),
//! symlink refusal, strict document size bounds, and canonical JSON serialization.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_core::json;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub(super) const MAX_STATE_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;

pub(super) fn validate_state_name(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 96
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b':')
        })
    {
        bail!("{label} identity is invalid");
    }
    Ok(())
}

/// Returns wall-clock Unix seconds for observational metadata only.
pub(crate) fn now_unix() -> Result<u64> {
    std::time::UNIX_EPOCH
        .elapsed()
        .context("system clock is before the Unix epoch")
        .map(|duration| duration.as_secs())
}

pub(super) fn state_root(override_root: Option<&Path>) -> Result<PathBuf> {
    let root = if let Some(root) = override_root {
        root.to_path_buf()
    } else if let Some(root) = absolute_environment_path("XDG_STATE_HOME")? {
        root.join("aos/maintain")
    } else {
        let home = absolute_environment_path("HOME")?
            .ok_or_else(|| anyhow::anyhow!("HOME is required when XDG_STATE_HOME is unset"))?;
        home.join(".local/state/aos/maintain")
    };
    if !root.is_absolute() {
        bail!("maintenance state root must be absolute");
    }
    Ok(root)
}

pub(super) fn cache_root() -> Result<PathBuf> {
    if let Some(root) = absolute_environment_path("XDG_CACHE_HOME")? {
        return Ok(root.join("aos/maintain"));
    }
    let home = absolute_environment_path("HOME")?
        .ok_or_else(|| anyhow::anyhow!("HOME is required when XDG_CACHE_HOME is unset"))?;
    Ok(home.join(".cache/aos/maintain"))
}

fn absolute_environment_path(name: &str) -> Result<Option<PathBuf>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        bail!("{name} must contain an absolute path");
    }
    Ok(Some(path))
}

pub(super) fn secure_directory(path: &Path) -> Result<()> {
    aos_fs::open_private_dir(
        path,
        aos_fs::CustodyPolicy::system_or_user_private()
            .create_missing(true)
            .enforce_leaf_mode(true),
    )
    .with_context(|| format!("securing maintenance state directory {}", path.display()))?;
    Ok(())
}

pub(super) fn read_bounded_regular_file(path: &Path, maximum: u64, label: &str) -> Result<Vec<u8>> {
    let max_bytes = usize::try_from(maximum).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::NotRegularFile | aos_fs::FsError::ExceedsLimit { .. } => {
                anyhow::anyhow!("{label} is unsafe or oversized")
            }
            other => {
                anyhow::Error::new(other).context(format!("reading {label} {}", path.display()))
            }
        }
    })
}

pub(super) fn atomic_write<T>(directory: &Path, name: &str, value: &T) -> Result<()>
where
    T: Serialize,
{
    let bytes = json::to_vec(value)?;
    if bytes.len() as u64 > MAX_STATE_DOCUMENT_BYTES {
        bail!("maintenance state document exceeds size limit");
    }
    atomic_write_bytes(directory, name, &bytes)
}

pub(super) fn atomic_write_bytes(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    aos_fs::write_atomic(
        &directory.join(name),
        bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .context("publishing maintenance state document")?;
    Ok(())
}

pub(super) fn write_immutable<T>(directory: &Path, name: &str, value: &T) -> Result<()>
where
    T: Serialize + DeserializeOwned,
{
    let destination = directory.join(name);
    if let Some(existing) = read_optional::<T>(&destination, "immutable maintenance object")? {
        let expected = json::to_vec(value)?;
        let actual = json::to_vec(&existing)?;
        if actual != expected {
            bail!("immutable maintenance object digest collision");
        }
        return Ok(());
    }
    atomic_write(directory, name, value)
}

pub(super) fn write_immutable_bytes(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 > MAX_STATE_DOCUMENT_BYTES {
        bail!("immutable maintenance byte object exceeds size limit");
    }
    let destination = directory.join(name);
    let max_bytes = usize::try_from(MAX_STATE_DOCUMENT_BYTES).unwrap_or(usize::MAX);
    match aos_fs::read_regular_optional(
        &destination,
        aos_fs::RegularReadOptions::nofollow(max_bytes),
    ) {
        Ok(Some(existing)) => {
            if existing != bytes {
                bail!("immutable maintenance byte object collision");
            }
            Ok(())
        }
        Ok(None) => atomic_write_bytes(directory, name, bytes),
        Err(aos_fs::FsError::NotRegularFile) => {
            bail!("immutable maintenance byte object is not a regular file");
        }
        Err(aos_fs::FsError::ExceedsLimit { .. }) => {
            bail!("immutable maintenance byte object exceeds size limit");
        }
        Err(error) => Err(error).context("reading immutable maintenance byte object"),
    }
}

pub(super) fn read_optional<T>(path: &Path, label: &str) -> Result<Option<T>>
where
    T: DeserializeOwned,
{
    let max_bytes = usize::try_from(MAX_STATE_DOCUMENT_BYTES).unwrap_or(usize::MAX);
    let Some(bytes) =
        aos_fs::read_regular_optional(path, aos_fs::RegularReadOptions::nofollow(max_bytes))
            .map_err(|error| match error {
                aos_fs::FsError::NotRegularFile => {
                    anyhow::anyhow!("{label} path is not a regular file")
                }
                aos_fs::FsError::ExceedsLimit { .. } => {
                    anyhow::anyhow!("{label} exceeds size limit")
                }
                other => anyhow::Error::new(other).context(format!("reading {label}")),
            })?
    else {
        return Ok(None);
    };
    json::from_slice(&bytes, label).map(Some)
}

pub(super) fn read_required<T>(path: &Path, label: &str) -> Result<T>
where
    T: DeserializeOwned,
{
    let max_bytes = usize::try_from(MAX_STATE_DOCUMENT_BYTES).unwrap_or(usize::MAX);
    let bytes = aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(max_bytes))
        .map_err(|error| match error {
            aos_fs::FsError::ExceedsLimit { .. } => anyhow::anyhow!("{label} exceeds size limit"),
            other => anyhow::Error::new(other).context(format!("reading {label}")),
        })?;
    json::from_slice(&bytes, label)
}
