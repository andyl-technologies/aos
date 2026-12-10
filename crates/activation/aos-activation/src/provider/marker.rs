//! Durable, bounded, symlink-safe JSON state marker storage for native providers.
//!
//! Native activation providers persist small per-target or per-provider claim
//! markers under a private `0o700` state directory. [`JsonMarkerStore`]
//! centralizes the shared security and durability invariants using [`aos_fs`]:
//!
//! - reads open marker files with `O_NOFOLLOW`, verify they are regular files,
//!   and enforce a hard byte ceiling against TOCTOU growth;
//! - writes verify the state root is not a symlink, clamp it to `0o700`, and
//!   publish markers atomically via `0o600` tempfiles with file and directory
//!   `fsync`.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use aos_core::Sha256Digest;
use aos_fs::{
    AtomicWriteOptions, CustodyPolicy, FsError, open_private_dir, open_regular_nofollow,
    read_bounded, sync_directory, write_atomic_at,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Selects the JSON serialization dialect used by a [`JsonMarkerStore`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JsonMarkerEncoding {
    /// Strict canonical AOS JSON (`aos_core::json`).
    #[default]
    Canonical,
    /// Ordinary `serde_json` encoding.
    Standard,
}

/// Typed durable JSON marker store rooted under a private provider directory.
#[derive(Clone, Debug)]
pub struct JsonMarkerStore<T> {
    root: PathBuf,
    max_bytes: usize,
    label: &'static str,
    encoding: JsonMarkerEncoding,
    _marker: PhantomData<fn() -> T>,
}

impl<T> JsonMarkerStore<T> {
    /// Creates a marker store using canonical AOS JSON under `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, max_bytes: usize, label: &'static str) -> Self {
        Self {
            root: root.into(),
            max_bytes,
            label,
            encoding: JsonMarkerEncoding::Canonical,
            _marker: PhantomData,
        }
    }

    /// Selects standard `serde_json` encoding instead of canonical AOS JSON.
    #[must_use]
    pub const fn with_encoding(mut self, encoding: JsonMarkerEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// Derives a safe flat marker filename from a domain separator and key.
    #[must_use]
    pub fn key_file_name(domain: &str, key: &str) -> String {
        Sha256Digest::separated(domain, key).hex()
    }

    /// Returns the full path of `file_name` beneath this store's root.
    #[must_use]
    pub fn path(&self, file_name: &str) -> PathBuf {
        self.root.join(file_name)
    }

    /// Removes `file_name` and syncs the parent directory, ignoring `NotFound`.
    ///
    /// # Errors
    ///
    /// Returns an error if removing an existing file or syncing the directory fails.
    pub fn remove(&self, file_name: &str) -> Result<()> {
        match fs::remove_file(self.path(file_name)) {
            Ok(()) => sync_directory(&self.root)
                .with_context(|| format!("syncing {} state root", self.label)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("removing {}", self.label)),
        }
    }
}

impl<T: DeserializeOwned> JsonMarkerStore<T> {
    /// Reads and decodes `file_name` beneath this store's root without
    /// following symlinks.
    ///
    /// Returns `Ok(None)` when the marker does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is a symlink or non-regular file,
    /// exceeds `max_bytes`, or cannot be decoded under the configured dialect.
    pub fn read(&self, file_name: &str) -> Result<Option<T>> {
        self.read_path(&self.path(file_name))
    }

    /// Reads and decodes a marker at `path` without following symlinks.
    ///
    /// Returns `Ok(None)` when `path` does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is a symlink or non-regular file,
    /// exceeds `max_bytes`, or cannot be decoded under the configured dialect.
    pub fn read_path(&self, path: &Path) -> Result<Option<T>> {
        let mut file = match open_regular_nofollow(path, false) {
            Ok(file) => file,
            Err(FsError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error).with_context(|| format!("reading {}", self.label)),
        };

        let bytes = read_bounded(&mut file, self.max_bytes)
            .with_context(|| format!("reading bounded {}", self.label))?;

        let value = match self.encoding {
            JsonMarkerEncoding::Canonical => aos_core::json::from_slice(&bytes, self.label)?,
            JsonMarkerEncoding::Standard => {
                serde_json::from_slice(&bytes).with_context(|| format!("decoding {}", self.label))?
            }
        };
        Ok(Some(value))
    }
}

impl<T: Serialize> JsonMarkerStore<T> {
    /// Ensures the private `0o700` state root exists and atomically publishes
    /// `value` to `file_name` with mode `0o600` and full durability.
    ///
    /// # Errors
    ///
    /// Returns an error when the state root is a symlink, cannot be created or
    /// hardened, encoding fails, or atomic publication fails.
    pub fn write(&self, file_name: &str, value: &T) -> Result<()> {
        let name = validate_marker_file_name(file_name, self.label)?;
        let policy = CustodyPolicy::system_or_user_private()
            .create_missing(true)
            .enforce_leaf_mode(true)
            .leaf_mode(0o700);
        let dir = open_private_dir(&self.root, policy)
            .with_context(|| format!("preparing {} state root", self.label))?;

        let bytes = match self.encoding {
            JsonMarkerEncoding::Canonical => {
                aos_core::json::canonical_json(&serde_json::to_value(value)?)?
            }
            JsonMarkerEncoding::Standard => serde_json::to_vec(value)?,
        };

        write_atomic_at(&dir, name, &bytes, AtomicWriteOptions::new().mode(0o600))
            .with_context(|| format!("writing {}", self.label))
    }
}

fn validate_marker_file_name<'a>(file_name: &'a str, label: &str) -> Result<&'a OsStr> {
    let mut components = Path::new(file_name).components();
    let name = match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => name,
        _ => anyhow::bail!("{label} file name must be a single path component"),
    };
    ensure!(!name.is_empty(), "{label} file name must not be empty");
    Ok(name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::symlink;

    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;

    use super::*;

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct SampleMarker {
        revision: String,
        active: bool,
    }

    #[test]
    fn round_trips_canonical_marker_and_rejects_symlinks_and_oversized_files() {
        let dir = TempDir::new().unwrap();
        let store = JsonMarkerStore::<SampleMarker>::new(dir.path().join("state"), 128, "sample");

        assert_eq!(store.read("a").unwrap(), None);

        let marker = SampleMarker {
            revision: "rev-1".to_string(),
            active: true,
        };
        store.write("a", &marker).unwrap();
        assert_eq!(store.read("a").unwrap(), Some(marker));

        let link = store.path("link");
        symlink(store.path("a"), &link).unwrap();
        assert!(store.read("link").is_err());

        fs::write(store.path("big"), vec![b'x'; 256]).unwrap();
        assert!(store.read("big").is_err());

        store.remove("a").unwrap();
        assert_eq!(store.read("a").unwrap(), None);
        store.remove("a").unwrap();
    }

    #[test]
    fn write_rejects_symlinked_state_root_and_symlinked_ancestors() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("real-target");
        fs::create_dir(&target).unwrap();

        let marker = SampleMarker {
            revision: "rev-2".to_string(),
            active: false,
        };

        let symlink_root = dir.path().join("root-link");
        symlink(&target, &symlink_root).unwrap();
        let root_store = JsonMarkerStore::<SampleMarker>::new(&symlink_root, 128, "sample");
        assert!(root_store.write("a", &marker).is_err());

        let nested_store =
            JsonMarkerStore::<SampleMarker>::new(symlink_root.join("nested"), 128, "sample");
        assert!(nested_store.write("a", &marker).is_err());
    }
}
