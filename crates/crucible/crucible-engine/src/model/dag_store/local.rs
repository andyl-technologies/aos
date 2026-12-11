//! Filesystem-backed content-addressed DAG storage.

use aos_fs::{
    AtomicWriteOptions, FsError, OverwritePolicy, RegularReadOptions, read_regular, write_atomic,
};

use super::*;

/// Maximum single DAG object size read into memory (256 MiB).
const LOCAL_DAG_OBJECT_MAX_BYTES: usize = 256 * 1024 * 1024;

fn fs_error_to_io(error: FsError) -> io::Error {
    match error {
        FsError::Io { source, .. } => source,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

/// Filesystem-backed [`DagStore`] using the two-level layout.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LocalDagStore {
    root: PathBuf,
}

impl LocalDagStore {
    /// Builds a local DAG store rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the store root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the two-level object path for `key`.
    ///
    /// The layout is `{root}/{first 2 hex chars}/{full hex hash}`.
    #[must_use]
    pub fn object_path(&self, key: &ContentHash) -> PathBuf {
        let hex = key.to_hex();
        self.root.join(&hex[0..2]).join(hex)
    }
}

impl DagStore for LocalDagStore {
    fn put(&self, bytes: &[u8]) -> Result<ContentHash, DagStoreError> {
        let key = ContentHash::from_bytes(bytes);
        let path = self.object_path(&key);
        let replace_existing = match read_regular(
            &path,
            RegularReadOptions::nofollow(LOCAL_DAG_OBJECT_MAX_BYTES),
        ) {
            Ok(existing) => {
                if ContentHash::from_bytes(&existing) == key && existing == bytes {
                    return Ok(key);
                }
                true
            }
            Err(error) if error.is_not_found() => false,
            Err(error) => {
                return Err(DagStoreError::Io {
                    operation: "read",
                    path,
                    source: fs_error_to_io(error),
                });
            }
        };

        let overwrite = if replace_existing {
            OverwritePolicy::Replace
        } else {
            OverwritePolicy::FailIfExists
        };
        let options = AtomicWriteOptions::new()
            .mode(0o644)
            .overwrite(overwrite)
            .create_parents(true);

        if let Err(error) = write_atomic(&path, bytes, options) {
            if error.is_already_exists()
                && let Ok(existing) = read_regular(
                    &path,
                    RegularReadOptions::nofollow(LOCAL_DAG_OBJECT_MAX_BYTES),
                )
                && ContentHash::from_bytes(&existing) == key
                && existing == bytes
            {
                return Ok(key);
            }
            return Err(DagStoreError::Io {
                operation: "write-atomic",
                path,
                source: fs_error_to_io(error),
            });
        }
        Ok(key)
    }

    fn get(&self, key: &ContentHash) -> Result<Vec<u8>, DagStoreError> {
        let path = self.object_path(key);
        let bytes = read_regular(
            &path,
            RegularReadOptions::nofollow(LOCAL_DAG_OBJECT_MAX_BYTES),
        )
        .map_err(|error| {
            if error.is_not_found() {
                DagStoreError::NotFound { key: *key }
            } else {
                DagStoreError::Io {
                    operation: "read",
                    path: path.clone(),
                    source: fs_error_to_io(error),
                }
            }
        })?;
        let actual = ContentHash::from_bytes(&bytes);
        if actual != *key {
            return Err(DagStoreError::ContentMismatch {
                expected: *key,
                actual,
            });
        }
        Ok(bytes)
    }

    fn exists(&self, key: &ContentHash) -> Result<bool, DagStoreError> {
        match self.get(key) {
            Ok(_) => Ok(true),
            Err(DagStoreError::NotFound { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn delete(&self, key: &ContentHash) -> Result<bool, DagStoreError> {
        let path = self.object_path(key);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(DagStoreError::Io {
                operation: "delete",
                path,
                source,
            }),
        }
    }
}
