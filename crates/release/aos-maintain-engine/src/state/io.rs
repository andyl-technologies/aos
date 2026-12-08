//! Low-level atomic, bounded, no-follow filesystem I/O for maintenance state.
//!
//! Enforces private directory permissions (`0700`), private file modes (`0600`),
//! symlink refusal, strict document size bounds, and canonical JSON serialization.

use std::fs::{self, File};
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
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
pub(in crate) fn now_unix() -> Result<u64> {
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
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!(
                "maintenance state path is not a real directory: {}",
                path.display()
            );
        }
    } else {
        fs::create_dir_all(path)
            .with_context(|| format!("creating maintenance state directory {}", path.display()))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("protecting maintenance state directory {}", path.display()))?;
    Ok(())
}

pub(super) fn read_bounded_regular_file(path: &Path, maximum: u64, label: &str) -> Result<Vec<u8>> {
    let metadata = path
        .symlink_metadata()
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > maximum {
        bail!("{label} is unsafe or oversized");
    }
    fs::read(path).with_context(|| format!("reading {label}"))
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
    if let Ok(metadata) = destination.symlink_metadata() {
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("immutable maintenance object is not a regular file");
        }
        let existing: T = read_required(&destination, "immutable maintenance object")?;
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
    let destination = directory.join(name);
    match destination.symlink_metadata() {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                bail!("immutable maintenance byte object is not a regular file");
            }
            if fs::read(&destination)? != bytes {
                bail!("immutable maintenance byte object collision");
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            atomic_write_bytes(directory, name, bytes)
        }
        Err(error) => Err(error).context("inspecting immutable maintenance byte object"),
    }
}

pub(super) fn read_optional<T>(path: &Path, label: &str) -> Result<Option<T>>
where
    T: DeserializeOwned,
{
    match path.symlink_metadata() {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                bail!("{label} path is not a regular file");
            }
            Ok(Some(read_required(path, label)?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspecting {label}")),
    }
}

pub(super) fn read_required<T>(path: &Path, label: &str) -> Result<T>
where
    T: DeserializeOwned,
{
    let file = File::open(path).with_context(|| format!("opening {label}"))?;
    let length = file.metadata()?.len();
    if length > MAX_STATE_DOCUMENT_BYTES {
        bail!("{label} exceeds size limit");
    }
    let capacity = usize::try_from(length).context("state document length does not fit memory")?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(MAX_STATE_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_DOCUMENT_BYTES {
        bail!("{label} exceeds size limit");
    }
    json::from_slice(&bytes, label)
}
