//! In-process local Nix store SQLite and physical NAR verification.
//!
//! When the caller's selected Nix store routes to a local filesystem store
//! (`local?root=<ROOT>` via `AOS_NIX_EVAL_STORE` or local `NIX_REMOTE=local`
//! over `/nix/store`), this module reads `ValidPaths` and `Refs` directly from
//! `db.sqlite` in read-only mode and hashes physical store objects in pure Rust
//! via [`super::nar::nar_identity_of_path`].
//!
//! Any registration miss, reference mismatch, or NAR mismatch fails closed
//! immediately. Non-local stores (such as `NIX_REMOTE=daemon`), custom test
//! executables outside `/nix/store`, or unavailable databases return `Ok(None)`
//! from [`LocalStore::resolve`] / [`LocalStore::open_db`] so callers fall back
//! to the bounded Nix subprocess path.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use aos_core::Sha256Digest;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

use super::nar::nar_identity_of_path;
use super::verification::{StoreObjectSpec, live_store_command};
use crate::retention::AdmittedArtifact;

const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolved local filesystem layout for a caller-selected Nix store.
pub(crate) struct LocalStore {
    store_dir: PathBuf,
    db_path: PathBuf,
    command: Command,
}

impl LocalStore {
    /// Resolves the physical store and SQLite database for a local Nix store route.
    ///
    /// Returns `Ok(None)` when the route uses a daemon/remote store, when an
    /// explicit executable does not belong to an immutable `/nix/store` Nix
    /// suite, or when the local store directory or database file is absent.
    ///
    /// # Errors
    /// Returns an error if the configured `AOS_NIX_STORE` or `AOS_NIX_EVAL_STORE`
    /// environment is invalid.
    pub(crate) fn resolve(executable: Option<&Path>) -> Result<Option<Self>> {
        let command = live_store_command(executable)?;

        // Match `aos_nix::identity::store_command`: an explicit executable must
        // resolve inside `/nix/store` with a sibling `nix` binary before taking
        // the in-process local fast path. Any synthetic test executable falls
        // through to the subprocess path so its behavior is never bypassed.
        if let Some(path) = executable {
            let Ok(canonical) = fs::canonicalize(path) else {
                return Ok(None);
            };
            let has_nix_sibling = canonical
                .parent()
                .map(|parent| parent.join("nix").is_file())
                .unwrap_or(false);
            if !canonical.starts_with("/nix/store") || !has_nix_sibling {
                return Ok(None);
            }
        }

        let Some((store_dir, db_path)) = resolve_local_paths(&command) else {
            return Ok(None);
        };

        if !db_path.is_file() || !is_real_directory(&store_dir) {
            return Ok(None);
        }

        Ok(Some(Self {
            store_dir,
            db_path,
            command,
        }))
    }

    /// Opens the Nix SQLite database in read-only mode.
    ///
    /// Returns `None` if opening or probing the `ValidPaths` schema fails, so
    /// callers can fall back to the Nix subprocess transport rather than
    /// masking transport incompatibilities (such as a strictly read-only WAL
    /// mount lacking `-shm`).
    pub(crate) fn open_db(&self) -> Option<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&self.db_path, flags).ok()?;
        conn.busy_timeout(SQLITE_BUSY_TIMEOUT).ok()?;
        // Probe schema availability before committing to the SQLite fast path.
        conn.prepare_cached("SELECT id FROM ValidPaths WHERE path = ?1")
            .ok()?;
        conn.prepare_cached(
            "SELECT v.path FROM Refs r JOIN ValidPaths v ON r.reference = v.id WHERE r.referrer = ?1",
        )
        .ok()?;
        Some(conn)
    }

    /// Queries the sorted, deduplicated direct reference hashes of a valid store root.
    ///
    /// Fails closed when `store_path` is not registered in `ValidPaths`.
    pub(crate) fn query_reference_hashes(
        &self,
        conn: &Connection,
        store_path: &str,
    ) -> Result<Vec<String>> {
        let id = lookup_valid_path_id(conn, store_path)?;
        let mut stmt = conn.prepare_cached(
            "SELECT v.path FROM Refs r JOIN ValidPaths v ON r.reference = v.id WHERE r.referrer = ?1",
        )?;
        let mut paths = stmt
            .query_map(params![id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .with_context(|| format!("reading references for {store_path} from Nix DB"))?;

        for path in &paths {
            let (root, suffix) = crate::nix::store_root_and_suffix(Path::new(path))
                .with_context(|| format!("nix-store returned malformed path {path:?}"))?;
            ensure!(
                suffix.as_os_str().is_empty(),
                "nix-store returned a path suffix"
            );
            ensure!(
                root.as_os_str() == OsStr::new(path),
                "nix-store returned a noncanonical path"
            );
        }
        paths.sort();
        let original_len = paths.len();
        paths.dedup();
        ensure!(
            paths.len() == original_len,
            "nix-store returned a duplicate store path"
        );

        paths
            .into_iter()
            .filter(|reference| reference != store_path)
            .map(|reference| {
                let name = Path::new(&reference)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .with_context(|| {
                        format!("store reference has no UTF-8 object name: {reference}")
                    })?;
                let hash = name
                    .get(..32)
                    .context("validated store reference has no 32-byte hash prefix")?;
                Ok(hash.to_string())
            })
            .collect()
    }

    /// Computes the physical NAR identity of a registered store object.
    ///
    /// Checks database validity first so unregistered files sitting on disk are
    /// rejected consistently with `nix store dump-path`.
    pub(crate) fn dump_identity(
        &self,
        conn: &Connection,
        store_path: &str,
    ) -> Result<(Sha256Digest, u64)> {
        let _ = lookup_valid_path_id(conn, store_path)?;
        let physical = self.physical_path(store_path)?;
        nar_identity_of_path(&physical)
            .with_context(|| format!("hashing store object {store_path}"))
    }

    /// Verifies a batch of store objects against `ValidPaths`, `Refs`, and physical NAR bytes.
    ///
    /// Phase 1 verifies every object's canonical identity, database registration,
    /// and direct references sequentially on one read-only SQLite connection.
    /// Phase 2 hashes the physical store objects in parallel across available
    /// CPU cores and fails closed on any NAR hash or byte-size mismatch.
    pub(crate) fn verify_batch(
        &self,
        conn: &Connection,
        specs: &[StoreObjectSpec<'_>],
        with_registration_proof: bool,
    ) -> Result<Vec<AdmittedArtifact>> {
        let mut physical_paths = Vec::with_capacity(specs.len());

        // Phase 1: check canonical paths, DB registration, and direct references
        // before touching any physical bytes on disk.
        for spec in specs {
            validate_canonical_store_root(spec.store_path)?;
            let actual_references = self.query_reference_hashes(conn, spec.store_path)?;
            ensure!(
                actual_references == spec.expected_references,
                "store object {} direct references differ from its authenticated catalog",
                spec.store_path
            );
            physical_paths.push(self.physical_path(spec.store_path)?);
        }

        // Phase 2: stream physical NAR bytes through SHA-256 in parallel.
        verify_physical_nars_parallel(specs, &physical_paths)?;

        Ok(specs
            .iter()
            .map(|spec| {
                if with_registration_proof {
                    AdmittedArtifact::registered(spec.store_path, &self.command)
                } else {
                    AdmittedArtifact::authenticated()
                }
            })
            .collect())
    }

    fn physical_path(&self, store_path: &str) -> Result<PathBuf> {
        let basename = store_path
            .strip_prefix("/nix/store/")
            .with_context(|| format!("store path lacks /nix/store/ prefix: {store_path}"))?;
        ensure!(
            !basename.is_empty() && !basename.contains('/') && basename != "." && basename != "..",
            "store path is not a single canonical root component: {store_path}"
        );
        ensure!(
            is_real_directory(&self.store_dir),
            "backing Nix store directory is not a real directory: {}",
            self.store_dir.display()
        );
        Ok(self.store_dir.join(basename))
    }
}

fn verify_physical_nars_parallel(
    specs: &[StoreObjectSpec<'_>],
    physical_paths: &[PathBuf],
) -> Result<()> {
    if specs.len() <= 1 {
        if let (Some(spec), Some(physical)) = (specs.first(), physical_paths.first()) {
            verify_one_physical_nar(spec, physical)?;
        }
        return Ok(());
    }

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(specs.len());

    if workers <= 1 {
        for (spec, physical) in specs.iter().zip(physical_paths) {
            verify_one_physical_nar(spec, physical)?;
        }
        return Ok(());
    }

    let next_index = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);

    let errors: Vec<Option<anyhow::Error>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_index = &next_index;
            let aborted = &aborted;
            handles.push(scope.spawn(move || -> Option<anyhow::Error> {
                loop {
                    if aborted.load(Ordering::Relaxed) {
                        return None;
                    }
                    let index = next_index.fetch_add(1, Ordering::Relaxed);
                    if index >= specs.len() {
                        return None;
                    }
                    if let Err(error) =
                        verify_one_physical_nar(&specs[index], &physical_paths[index])
                    {
                        aborted.store(true, Ordering::Relaxed);
                        return Some(error);
                    }
                }
            }));
        }

        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(error) => error,
                Err(_) => Some(anyhow::anyhow!("parallel NAR verification worker panicked")),
            })
            .collect()
    });

    for error in errors.into_iter().flatten() {
        return Err(error);
    }
    Ok(())
}

fn verify_one_physical_nar(spec: &StoreObjectSpec<'_>, physical: &Path) -> Result<()> {
    let (actual_hash, actual_size) = nar_identity_of_path(physical)
        .with_context(|| format!("hashing store object {}", spec.store_path))?;
    ensure!(
        actual_hash == spec.expected_hash,
        "store object {} NAR mismatch: expected {}, observed {actual_hash}",
        spec.store_path,
        spec.expected_hash
    );
    ensure!(
        actual_size == spec.expected_size,
        "store object {} NAR size mismatch: expected {}, observed {actual_size}",
        spec.store_path,
        spec.expected_size
    );
    Ok(())
}

fn lookup_valid_path_id(conn: &Connection, store_path: &str) -> Result<i64> {
    let mut stmt = conn.prepare_cached("SELECT id FROM ValidPaths WHERE path = ?1")?;
    let id = stmt
        .query_row(params![store_path], |row| row.get::<_, i64>(0))
        .optional()
        .with_context(|| format!("querying Nix DB validity for {store_path}"))?;
    let Some(id) = id else {
        bail!(
            "nix-store --query --references {store_path} failed: path '{store_path}' is not valid"
        );
    };
    Ok(id)
}

fn validate_canonical_store_root(store_path: &str) -> Result<()> {
    let (root, suffix) = crate::nix::store_root_and_suffix(Path::new(store_path))
        .context("retention member does not name a canonical Nix store path")?;
    ensure!(
        suffix.as_os_str().is_empty(),
        "retention member is not a store root"
    );
    ensure!(
        root.as_os_str() == OsStr::new(store_path),
        "retention member path is not canonical"
    );
    Ok(())
}

fn resolve_local_paths(command: &Command) -> Option<(PathBuf, PathBuf)> {
    if let Some(eval_store) = std::env::var_os("AOS_NIX_EVAL_STORE") {
        let uri = eval_store.to_str()?;
        let root = uri.strip_prefix("local?root=")?;
        let root_path = PathBuf::from(root);
        return Some((
            root_path.join("nix/store"),
            root_path.join("nix/var/nix/db/db.sqlite"),
        ));
    }

    let overrides: BTreeMap<&OsStr, Option<&OsStr>> = command.get_envs().collect();
    let effective_env = |key: &str| -> Option<OsString> {
        let key_os = OsStr::new(key);
        if let Some(value) = overrides.get(key_os) {
            value.map(OsStr::to_os_string)
        } else {
            std::env::var_os(key)
        }
    };

    // Only use direct local SQLite + filesystem verification when routing is
    // explicitly local or unset. Daemon or remote URIs use the subprocess path.
    if let Some(remote) = effective_env("NIX_REMOTE") {
        if !remote.is_empty() && remote != OsStr::new("local") {
            return None;
        }
    }

    let store_dir = effective_env("NIX_STORE_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/nix/store"));
    // Canonical logical store identities are always rooted under `/nix/store`.
    // Custom store directories fall back to the subprocess verifier.
    if store_dir != Path::new("/nix/store") {
        return None;
    }

    let state_dir = effective_env("NIX_STATE_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/nix/var/nix"));

    Some((store_dir, state_dir.join("db/db.sqlite")))
}

fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_dir())
        .unwrap_or(false)
}
