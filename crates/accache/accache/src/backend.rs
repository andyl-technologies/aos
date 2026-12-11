//! Concurrent Bazel-layout disk storage and REAPI v2 Unix-socket storage,
//! with side metadata outside any CAS root.
//!
//! ```text
//! cache/ac/ab/abcdef...       ActionResult protobuf
//! cache/cas/ab/abcdef...      SHA-256 addressed bytes
//! state/locks/<action>       advisory lock, never unlinked
//! state/locks/rust-dir-<sha> shared/exclusive Rust output-directory lock
//! state/events/<unique>.json immutable provenance event
//! ```
//! Blobs are committed before action results. Readers verify every digest and
//! stage every output before replacing any destination. Eviction or damage is
//! a recoverable miss. No writable build output is hardlinked into the CAS.
//!
//! When `ACCACHE_REAPI_SOCKET` is configured, reads and writes flow through
//! [`crate::reapi_unix::ReapiUnixClient`]. When `ACCACHE_DIR` is also set, it
//! operates as an L1 local disk mirror in front of the remote REAPI store.

use std::os::unix::fs::PermissionsExt;
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Result, bail, ensure};
use prost::Message;

use crate::{
    model::{DynamicOutputs, hash},
    proto::{ActionResult, Digest, OutputFile},
    reapi_unix::{ReapiUnixClient, validate_digest},
};

/// Abstraction over CAS and ActionCache storage backends.
pub trait CacheStore {
    /// Stores immutable bytes in CAS and returns their verified [`Digest`].
    ///
    /// # Errors
    /// Returns an error if the blob cannot be persisted or its length cannot
    /// be represented.
    fn put_blob(&self, bytes: &[u8]) -> Result<Digest>;

    /// Reads and verifies CAS bytes matching `digest`.
    ///
    /// # Errors
    /// Returns an error when the blob is missing, corrupt, or unreadable.
    fn get_blob(&self, digest: &Digest) -> Result<Vec<u8>>;

    /// Fetches and validates a cached [`ActionResult`] for `action`.
    ///
    /// # Errors
    /// Returns an error when the entry is absent, corrupt, unsuccessful, or
    /// contains unsupported protobuf fields.
    fn get_action_result(&self, action: &Digest) -> Result<ActionResult>;

    /// Publishes an [`ActionResult`] for `action` after its blobs exist.
    ///
    /// # Errors
    /// Returns an error if persistence fails.
    fn put_action_result(&self, action: &Digest, result: &ActionResult) -> Result<()>;

    /// Refreshes access metadata for an action result after a full restore.
    ///
    /// # Errors
    /// Returns an error if local mtime updates fail.
    fn touch_action_result(&self, action: &Digest) -> Result<()>;

    /// Reads a verified CAS blob by hash from a local disk cache, if present.
    ///
    /// # Errors
    /// Returns an error for an invalid SHA-256 key.
    fn read_local_blob(&self, key: &str) -> Result<Option<Vec<u8>>>;
}

/// Local Bazel-layout disk storage (`cas/` and `ac/`).
pub struct LocalDiskStore {
    root: PathBuf,
}

impl LocalDiskStore {
    /// Opens or creates the `cas/` and `ac/` directories under `root`.
    ///
    /// # Errors
    /// Returns an error if directories cannot be created or canonicalized.
    pub fn new(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root)?;
        let root = root.canonicalize()?;
        fs::create_dir_all(root.join("cas"))?;
        fs::create_dir_all(root.join("ac"))?;
        Ok(Self { root })
    }

    /// Resolves a validated lowercase SHA-256 key in a cache namespace.
    ///
    /// # Errors
    /// Returns an error when `key` is not a canonical 64-character SHA-256 hex digest.
    pub fn path(&self, kind: &str, key: &str) -> Result<PathBuf> {
        validate_sha256_key(key)?;
        Ok(self.root.join(kind).join(&key[..2]).join(key))
    }

    fn put_blob_with_digest(&self, digest: &Digest, bytes: &[u8]) -> Result<()> {
        atomic(&self.path("cas", &digest.hash)?, bytes)
    }
}

impl CacheStore for LocalDiskStore {
    fn put_blob(&self, bytes: &[u8]) -> Result<Digest> {
        let digest = Digest {
            hash: hash(bytes),
            size_bytes: bytes.len().try_into()?,
        };
        self.put_blob_with_digest(&digest, bytes)?;
        Ok(digest)
    }

    fn get_blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        validate_digest(digest)?;
        let path = self.path("cas", &digest.hash)?;
        let bytes = fs::read(&path)?;
        ensure!(
            bytes.len() as i64 == digest.size_bytes && hash(&bytes) == digest.hash,
            "missing or corrupt CAS blob {}",
            digest.hash
        );
        // Bazel's collector uses access mtimes rather than maintaining a DB.
        touch(&path)?;
        Ok(bytes)
    }

    fn get_action_result(&self, action: &Digest) -> Result<ActionResult> {
        validate_digest(action)?;
        let path = self.path("ac", &action.hash)?;
        let bytes = fs::read(&path)?;
        let result = ActionResult::decode(bytes.as_slice())?;
        ensure!(
            result.encode_to_vec() == bytes && result.exit_code == 0,
            "unsupported or unsuccessful action result"
        );
        Ok(result)
    }

    fn put_action_result(&self, action: &Digest, result: &ActionResult) -> Result<()> {
        validate_digest(action)?;
        atomic(&self.path("ac", &action.hash)?, &result.encode_to_vec())
    }

    fn touch_action_result(&self, action: &Digest) -> Result<()> {
        let path = self.path("ac", &action.hash)?;
        touch(&path)
    }

    fn read_local_blob(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path("cas", key)?;
        match fs::read(path) {
            Ok(bytes) if hash(&bytes) == key => Ok(Some(bytes)),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

/// REAPI v2 Unix-socket store with an optional L1 local disk mirror.
pub struct ReapiUnixStore {
    client: ReapiUnixClient,
    l1: Option<LocalDiskStore>,
}

impl ReapiUnixStore {
    /// Creates a REAPI v2 store backed by `client` and an optional L1 disk mirror.
    pub fn new(client: ReapiUnixClient, l1: Option<LocalDiskStore>) -> Self {
        Self { client, l1 }
    }
}

impl CacheStore for ReapiUnixStore {
    fn put_blob(&self, bytes: &[u8]) -> Result<Digest> {
        let digest = self.client.put_blob(bytes)?;
        if let Some(l1) = &self.l1 {
            l1.put_blob_with_digest(&digest, bytes)?;
        }
        Ok(digest)
    }

    fn get_blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        validate_digest(digest)?;
        if let Some(l1) = &self.l1
            && let Ok(bytes) = l1.get_blob(digest)
        {
            return Ok(bytes);
        }
        let Some(bytes) = self.client.get_blob(digest)? else {
            bail!("missing remote CAS blob {}", digest.hash);
        };
        if let Some(l1) = &self.l1 {
            let _ = l1.put_blob_with_digest(digest, &bytes);
        }
        Ok(bytes)
    }

    fn get_action_result(&self, action: &Digest) -> Result<ActionResult> {
        validate_digest(action)?;
        if let Some(l1) = &self.l1
            && let Ok(result) = l1.get_action_result(action)
        {
            return Ok(result);
        }
        let Some(result) = self.client.get_action_result(action)? else {
            bail!("missing remote action result {}", action.hash);
        };
        ensure!(
            result.exit_code == 0,
            "unsupported or unsuccessful action result"
        );
        if let Some(l1) = &self.l1 {
            let _ = l1.put_action_result(action, &result);
        }
        Ok(result)
    }

    fn put_action_result(&self, action: &Digest, result: &ActionResult) -> Result<()> {
        validate_digest(action)?;
        self.client.update_action_result(action, result)?;
        if let Some(l1) = &self.l1 {
            l1.put_action_result(action, result)?;
        }
        Ok(())
    }

    fn touch_action_result(&self, action: &Digest) -> Result<()> {
        if let Some(l1) = &self.l1 {
            let _ = l1.touch_action_result(action);
        }
        Ok(())
    }

    fn read_local_blob(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match &self.l1 {
            Some(l1) => l1.read_local_blob(key),
            None => {
                validate_sha256_key(key)?;
                Ok(None)
            }
        }
    }
}

/// Active storage backend selected by `accache` configuration.
pub enum StoreBackend {
    /// Bazel-layout local disk cache (`ACCACHE_DIR`).
    LocalDisk(LocalDiskStore),
    /// REAPI v2 Unix-socket cache (`ACCACHE_REAPI_SOCKET`) with optional L1 mirror.
    ReapiUnix(ReapiUnixStore),
}

impl CacheStore for StoreBackend {
    fn put_blob(&self, bytes: &[u8]) -> Result<Digest> {
        match self {
            Self::LocalDisk(store) => store.put_blob(bytes),
            Self::ReapiUnix(store) => store.put_blob(bytes),
        }
    }

    fn get_blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        match self {
            Self::LocalDisk(store) => store.get_blob(digest),
            Self::ReapiUnix(store) => store.get_blob(digest),
        }
    }

    fn get_action_result(&self, action: &Digest) -> Result<ActionResult> {
        match self {
            Self::LocalDisk(store) => store.get_action_result(action),
            Self::ReapiUnix(store) => store.get_action_result(action),
        }
    }

    fn put_action_result(&self, action: &Digest, result: &ActionResult) -> Result<()> {
        match self {
            Self::LocalDisk(store) => store.put_action_result(action, result),
            Self::ReapiUnix(store) => store.put_action_result(action, result),
        }
    }

    fn touch_action_result(&self, action: &Digest) -> Result<()> {
        match self {
            Self::LocalDisk(store) => store.touch_action_result(action),
            Self::ReapiUnix(store) => store.touch_action_result(action),
        }
    }

    fn read_local_blob(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match self {
            Self::LocalDisk(store) => store.read_local_blob(key),
            Self::ReapiUnix(store) => store.read_local_blob(key),
        }
    }
}

/// Owns the configured cache store and separate invocation metadata root.
pub struct Backend {
    store: StoreBackend,
    /// Canonical directory containing locks and provenance, outside any CAS root.
    pub state: PathBuf,
    _ephemeral_state: Option<tempfile::TempDir>,
}

/// Describes the fixed and compiler-generated files published for one action.
pub struct PublicationOutputs<'a> {
    /// Output paths known before compilation.
    pub fixed: &'a [String],
    /// Fixed output paths that may legitimately be absent.
    pub optional: &'a BTreeSet<String>,
    /// Scope of compiler-generated output names, when one is enabled.
    pub dynamic: Option<&'a DynamicOutputs>,
    /// Files observed to be created or rewritten by this compilation.
    pub generated: &'a [String],
}

/// Contains validated cached bytes and the paths restored for this invocation.
pub struct RestoredAction {
    /// Cache result containing compiler stdout and stderr.
    pub result: ActionResult,
    /// Validated local output paths restored from the result.
    pub paths: Vec<String>,
}

impl Backend {
    /// Creates local disk storage directories and rejects overlapping data/state roots.
    ///
    /// # Errors
    /// Returns an error for filesystem failures or nested roots.
    pub fn new(root: PathBuf, state: PathBuf) -> Result<Self> {
        let disk = LocalDiskStore::new(root)?;
        let state = init_state_dir(state, Some(&disk.root))?;
        Ok(Self {
            store: StoreBackend::LocalDisk(disk),
            state,
            _ephemeral_state: None,
        })
    }

    /// Creates a REAPI v2 Unix-socket backend with optional L1 disk mirror and state root.
    ///
    /// When `state` is `None`, advisory locks and provenance events fall back
    /// to a directory under the system temporary directory (or an ephemeral
    /// temporary directory if the shared fallback path is unavailable).
    ///
    /// # Errors
    /// Returns an error for filesystem failures or overlapping L1/state roots.
    pub fn with_reapi_unix(
        socket_path: PathBuf,
        instance_name: String,
        l1_root: Option<PathBuf>,
        state: Option<PathBuf>,
    ) -> Result<Self> {
        let l1 = l1_root.map(LocalDiskStore::new).transpose()?;
        let l1_path = l1.as_ref().map(|store| store.root.as_path());
        let (state, ephemeral) = resolve_reapi_state_dir(state, &socket_path, l1_path)?;
        let client = ReapiUnixClient::new(socket_path, instance_name);
        Ok(Self {
            store: StoreBackend::ReapiUnix(ReapiUnixStore::new(client, l1)),
            state,
            _ephemeral_state: ephemeral,
        })
    }

    /// Publishes immutable bytes in the CAS and returns their digest.
    ///
    /// # Errors
    /// Returns an error if the blob cannot be written or its size represented.
    pub fn put(&self, bytes: &[u8]) -> Result<Digest> {
        self.store.put_blob(bytes)
    }

    /// Reads and verifies CAS bytes matching `digest`.
    ///
    /// # Errors
    /// Returns an error if the blob is missing, corrupt, or unreadable.
    pub fn get(&self, digest: &Digest) -> Result<Vec<u8>> {
        self.store.get_blob(digest)
    }

    /// Reads a verified CAS blob by hash from local disk when available.
    ///
    /// # Errors
    /// Returns an error if `key` is not a canonical SHA-256 hex digest.
    pub fn read_local_blob(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.store.read_local_blob(key)
    }

    /// Acquires the per-action OS lock, released when its descriptor closes.
    ///
    /// # Errors
    /// Returns an error for invalid action keys or filesystem locking failures.
    pub fn lock(&self, action: &str) -> Result<File> {
        validate_sha256_key(action)?;
        self.lock_named(action)
    }

    /// Serializes actions that may write the same compiler-generated files.
    ///
    /// # Errors
    /// Returns an error if the scope lock cannot be created or acquired.
    pub fn lock_scope(&self, scope: &DynamicOutputs) -> Result<File> {
        let identity = format!("{}\0{}", scope.directory, scope.prefix);
        self.lock_named(&format!("scope-{}", hash(identity.as_bytes())))
    }

    /// Coordinates Rust compilers sharing one output directory.
    ///
    /// Ordinary compiles take a shared lock. Saved temporary output discovery
    /// takes an exclusive lock so another compiler's random metadata directory
    /// cannot be mistaken for this action's side output.
    ///
    /// # Errors
    /// Returns an error if the directory lock cannot be opened or acquired.
    pub fn lock_rust_directory(&self, directory: &str, exclusive: bool) -> Result<File> {
        let name = format!("rust-dir-{}", hash(directory.as_bytes()));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.state.join("locks").join(name))?;
        if exclusive {
            lock.lock()?;
        } else {
            lock.lock_shared()?;
        }
        Ok(lock)
    }

    fn lock_named(&self, name: &str) -> Result<File> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.state.join("locks").join(name))?;
        lock.lock()?;
        Ok(lock)
    }

    /// Validates a cached result and restores its exact invocation output set.
    ///
    /// # Errors
    /// Returns an error for missing/corrupt entries, output mismatches, or failed
    /// writes; callers treat these failures as misses and compile normally.
    pub fn restore(
        &self,
        action: &Digest,
        outputs: &[String],
        optional: &BTreeSet<String>,
        dynamic: Option<&DynamicOutputs>,
    ) -> Result<RestoredAction> {
        let result = self.store.get_action_result(action)?;
        ensure!(
            result.exit_code == 0,
            "unsupported or unsuccessful action result"
        );
        let fixed_destinations: std::collections::BTreeMap<_, _> = outputs
            .iter()
            .map(|path| Ok((wire_output(path)?, path.to_owned())))
            .collect::<Result<_>>()?;
        let mut destinations = fixed_destinations.clone();
        for file in &result.output_files {
            if !destinations.contains_key(&file.path) {
                let destination = dynamic
                    .and_then(|scope| dynamic_destination(scope, &file.path))
                    .ok_or_else(|| anyhow::anyhow!("unexpected cached output"))?;
                destinations.insert(file.path.clone(), destination);
            }
        }
        let actual: BTreeSet<_> = result
            .output_files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        ensure!(
            actual.len() == result.output_files.len()
                && fixed_destinations
                    .iter()
                    .all(|(wire, path)| actual.contains(wire.as_str()) || optional.contains(path)),
            "cached output set differs from invocation"
        );
        let mut staged = Vec::new();
        for output in &result.output_files {
            let destination = safe_output(
                destinations
                    .get(&output.path)
                    .ok_or_else(|| anyhow::anyhow!("unexpected cached output"))?,
            )?;
            let data = self.get(
                output
                    .digest
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("no output digest"))?,
            )?;
            let parent = destination.parent().unwrap_or(Path::new("."));
            fs::create_dir_all(parent)?;
            if !fixed_destinations.contains_key(&output.path) {
                let scope = dynamic.ok_or_else(|| anyhow::anyhow!("missing dynamic scope"))?;
                ensure!(
                    parent.canonicalize()?.starts_with(&scope.directory),
                    "dynamic output parent escaped its directory"
                );
            }
            // Set the creation mode before opening the file: the kernel then
            // applies the caller's umask or inherited ACL. A later chmod(0644)
            // would remove the write permission shared Cargo targets need.
            let mut temporary = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(if output.is_executable {
                    0o777
                } else {
                    0o666
                }))
                .tempfile_in(parent)?;
            temporary.write_all(&data)?;
            staged.push((temporary, destination));
        }
        // Absence is part of an optional output's cached result; do not leave
        // a stale .dwo from an earlier invocation next to a restored object.
        for missing in optional
            .iter()
            .filter(|path| wire_output(path).is_ok_and(|wire| !actual.contains(wire.as_str())))
        {
            match fs::remove_file(safe_output(missing)?) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        for (temporary, destination) in staged {
            temporary.persist(destination)?;
        }
        self.store.touch_action_result(action)?;
        let paths = result
            .output_files
            .iter()
            .map(|file| {
                destinations
                    .get(&file.path)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("missing restored destination"))
            })
            .collect::<Result<_>>()?;
        Ok(RestoredAction { result, paths })
    }

    /// Stores successful compiler outputs before publishing their action result.
    ///
    /// # Errors
    /// Returns an error for missing required outputs, non-regular artifacts, or
    /// storage failures. A partial publication cannot produce a valid hit.
    pub fn publish(
        &self,
        action: &Digest,
        outputs: PublicationOutputs<'_>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    ) -> Result<Vec<String>> {
        let mut files = Vec::new();
        let mut paths = Vec::new();
        for output in outputs.fixed {
            let path = safe_output(output)?;
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && outputs.optional.contains(output) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            ensure!(metadata.is_file(), "compiler output is not a regular file");
            files.push(OutputFile {
                path: wire_output(output)?,
                digest: Some(self.put(&fs::read(path)?)?),
                is_executable: metadata.permissions().mode() & 0o111 != 0,
            });
            paths.push(output.clone());
        }
        for output in outputs.generated {
            let scope = outputs
                .dynamic
                .ok_or_else(|| anyhow::anyhow!("undeclared dynamic output"))?;
            let path = safe_output(output)?;
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(metadata.is_file(), "dynamic output is not a regular file");
            files.push(OutputFile {
                path: wire_dynamic_output(scope, &path)?,
                digest: Some(self.put(&fs::read(path)?)?),
                is_executable: metadata.permissions().mode() & 0o111 != 0,
            });
            paths.push(output.clone());
        }
        self.store.put_action_result(
            action,
            &ActionResult {
                output_files: files,
                exit_code: 0,
                stdout_raw: stdout,
                stderr_raw: stderr,
            },
        )?;
        Ok(paths)
    }
}

fn validate_sha256_key(key: &str) -> Result<()> {
    ensure!(
        key.len() == 64
            && key
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid SHA-256 key"
    );
    Ok(())
}

fn init_state_dir(state: PathBuf, cache_root: Option<&Path>) -> Result<PathBuf> {
    fs::create_dir_all(&state)?;
    let state = state.canonicalize()?;
    if let Some(root) = cache_root {
        ensure!(
            !state.starts_with(root) && !root.starts_with(&state),
            "cache and state directories must be separate, non-nested roots"
        );
    }
    for directory in [
        state.join("locks"),
        state.join("events"),
        state.join("latest"),
    ] {
        fs::create_dir_all(directory)?;
    }
    Ok(state)
}

fn resolve_reapi_state_dir(
    configured: Option<PathBuf>,
    socket_path: &Path,
    l1_root: Option<&Path>,
) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
    if let Some(state) = configured {
        return Ok((init_state_dir(state, l1_root)?, None));
    }
    let suffix = &hash(socket_path.as_os_str().as_encoded_bytes())[..16];
    let shared_fallback = std::env::temp_dir().join(format!("accache-state-{suffix}"));
    if let Ok(state) = init_state_dir(shared_fallback, l1_root) {
        return Ok((state, None));
    }
    let ephemeral = tempfile::tempdir()?;
    let state = init_state_dir(ephemeral.path().to_owned(), l1_root)?;
    Ok((state, Some(ephemeral)))
}

/// Refreshes access age using the kernel's current time. Explicit timestamps
/// require ownership even on a writable file; UTIME_NOW for both timestamps
/// permits the different Nix build users authorized by the cache's default ACL.
fn touch(path: &Path) -> Result<()> {
    let now = rustix::fs::Timespec {
        tv_sec: 0,
        tv_nsec: rustix::fs::UTIME_NOW,
    };
    rustix::fs::futimens(
        File::open(path)?,
        &rustix::fs::Timestamps {
            last_access: now,
            last_modification: now,
        },
    )?;
    Ok(())
}

/// Validates a caller-supplied output destination, never an untrusted cache path.
///
/// Absolute paths are necessary for Cargo's persistent target directory. The
/// backend maps wire names back through this invocation's exact destination set.
///
/// # Errors
/// Returns an error for an empty, stream, or directory destination.
pub fn safe_output(value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    ensure!(
        !value.is_empty() && value != "-" && path.file_name().is_some(),
        "output is not a file destination: {value}"
    );
    Ok(path.to_owned())
}

/// Encodes a destination as a legal REAPI output path without exposing it as
/// filesystem authority. The action inventory retains the original mapping.
///
/// # Errors
/// Returns an error for an invalid destination or unavailable working directory.
pub fn wire_output(value: &str) -> Result<String> {
    let path = std::env::current_dir()?.join(safe_output(value)?);
    Ok(format!(
        "outputs/{}",
        hash(path.as_os_str().as_encoded_bytes())
    ))
}

/// Names one bounded output directory in the local REAPI command.
pub fn wire_dynamic_root(scope: &DynamicOutputs) -> String {
    format!(
        "outputs/{}",
        hash(Path::new(&scope.directory).as_os_str().as_encoded_bytes())
    )
}

fn wire_dynamic_output(scope: &DynamicOutputs, path: &Path) -> Result<String> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("dynamic output has no parent"))?
        .canonicalize()?;
    let parent = parent
        .strip_prefix(&scope.directory)
        .map_err(|_| anyhow::anyhow!("dynamic output escaped its directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid dynamic output filename"))?;
    let relative = parent.join(name);
    ensure!(
        scope.accepts(&relative),
        "dynamic output name is outside its declared scope"
    );
    Ok(format!(
        "{}/{}",
        wire_dynamic_root(scope),
        relative.display()
    ))
}

fn dynamic_destination(scope: &DynamicOutputs, wire: &str) -> Option<String> {
    let root = wire_dynamic_root(scope);
    let relative_name = wire.strip_prefix(&format!("{root}/"))?;
    if relative_name
        .split('/')
        .any(|component| matches!(component, "" | "." | ".."))
    {
        return None;
    }
    let relative = Path::new(relative_name);
    if !scope.accepts(relative) {
        return None;
    }
    Some(
        Path::new(&scope.directory)
            .join(relative)
            .to_string_lossy()
            .into_owned(),
    )
}

/// Publishes a complete file with an atomic rename in the destination filesystem.
///
/// # Errors
/// Returns an error if the parent, staging file, or rename cannot be completed.
pub fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o664))
        .tempfile_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Backend, dynamic_destination, wire_dynamic_root};
    use crate::model::DynamicOutputs;
    use std::{
        sync::{Arc, mpsc},
        thread,
        time::Duration,
    };

    #[test]
    fn dynamic_cache_paths_cannot_escape_the_declared_output_scope() {
        let scope = DynamicOutputs {
            directory: "/build/target".into(),
            prefix: "example.".into(),
            suffix: ".dwo".into(),
            nested_prefixes: Vec::new(),
        };
        let root = wire_dynamic_root(&scope);
        let expected = "/build/target/example.hash-cgu.0.rcgu.dwo";

        assert_eq!(
            dynamic_destination(&scope, &format!("{root}/example.hash-cgu.0.rcgu.dwo")),
            Some(expected.into())
        );
        for wire in [
            format!("{root}/../example.hash-cgu.0.rcgu.dwo"),
            format!("{root}/subdir/example.hash-cgu.0.rcgu.dwo"),
            format!("{root}/other.hash-cgu.0.rcgu.dwo"),
            "outputs/other/example.hash-cgu.0.rcgu.dwo".into(),
        ] {
            assert!(dynamic_destination(&scope, &wire).is_none(), "{wire}");
        }
    }

    #[test]
    fn saved_rust_metadata_paths_stay_beneath_random_directories() {
        let scope = DynamicOutputs {
            directory: "/build/target".into(),
            prefix: "example.".into(),
            suffix: String::new(),
            nested_prefixes: vec!["rmeta".into(), "rustc".into()],
        };
        let root = wire_dynamic_root(&scope);

        assert_eq!(
            dynamic_destination(&scope, &format!("{root}/rustcAB1234/lib.rmeta")),
            Some("/build/target/rustcAB1234/lib.rmeta".into())
        );
        for wire in [
            format!("{root}/rustcAB1234/../other.rmeta"),
            format!("{root}/rustcAB1234/../../other.rmeta"),
            format!("{root}/unrelated/lib.rmeta"),
            format!("{root}/rmetaAB1234//full.rmeta"),
        ] {
            assert!(dynamic_destination(&scope, &wire).is_none(), "{wire}");
        }
    }

    #[test]
    fn saved_rust_actions_wait_for_other_compilers_in_the_target() -> anyhow::Result<()> {
        let temporary = tempfile::tempdir()?;
        let backend = Arc::new(Backend::new(
            temporary.path().join("cache"),
            temporary.path().join("state"),
        )?);
        let first = backend.lock_rust_directory("/build/target", false)?;
        let second = backend.lock_rust_directory("/build/target", false)?;
        let (starting, started) = mpsc::channel();
        let (acquired, finished) = mpsc::channel();
        let contender = Arc::clone(&backend);

        let worker = thread::spawn(move || -> anyhow::Result<()> {
            starting.send(())?;
            let exclusive = contender.lock_rust_directory("/build/target", true)?;
            acquired.send(())?;
            drop(exclusive);
            Ok(())
        });
        started.recv_timeout(Duration::from_secs(1))?;
        assert!(finished.recv_timeout(Duration::from_millis(50)).is_err());

        drop(first);
        assert!(finished.recv_timeout(Duration::from_millis(50)).is_err());
        drop(second);
        finished.recv_timeout(Duration::from_secs(1))?;
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("lock contender panicked"))??;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writes_non_world_writable_file() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let temporary = tempfile::tempdir()?;
        let target = temporary.path().join("entry.bin");
        super::atomic(&target, b"cached-bytes")?;
        let mode = std::fs::metadata(&target)?.permissions().mode() & 0o777;
        assert_eq!(mode & 0o002, 0, "cache entry must not be world-writable");
        assert_eq!(std::fs::read(&target)?, b"cached-bytes");
        Ok(())
    }

    #[test]
    fn reapi_unix_backend_round_trips_publish_and_restore_without_l1() -> anyhow::Result<()> {
        use std::collections::BTreeSet;

        use super::PublicationOutputs;
        use crate::{
            model::hash,
            proto::Digest,
            reapi_unix::{BATCH_BLOB_THRESHOLD, test_support::MockReapiServer},
        };

        let temporary = tempfile::tempdir()?;
        let socket_path = temporary.path().join("reapi.sock");
        let server = MockReapiServer::start(&socket_path)?;

        // Configure REAPI-only backend with no L1 dir and fallback state dir.
        let backend = Backend::with_reapi_unix(socket_path, "accache-ci".into(), None, None)?;

        let out_small = temporary.path().join("hello.o");
        let out_large = temporary.path().join("debug.dwo");
        let small_bytes = b"object-file-payload".to_vec();
        let large_bytes: Vec<u8> = (0..(BATCH_BLOB_THRESHOLD + 8192))
            .map(|i| ((i * 31) % 251) as u8)
            .collect();
        std::fs::write(&out_small, &small_bytes)?;
        std::fs::write(&out_large, &large_bytes)?;

        let action = Digest {
            hash: hash(b"reapi-backend-action"),
            size_bytes: 20,
        };
        let outputs = vec![
            out_small.to_string_lossy().into_owned(),
            out_large.to_string_lossy().into_owned(),
        ];
        let optional = BTreeSet::new();

        // Missing action is a clean error (treated as cache miss by caller).
        assert!(backend.restore(&action, &outputs, &optional, None).is_err());

        // Publish commits small blob via BatchUpdateBlobs and large blob via ByteStream/Write.
        let published = backend.publish(
            &action,
            PublicationOutputs {
                fixed: &outputs,
                optional: &optional,
                dynamic: None,
                generated: &[],
            },
            b"stdout-ok".to_vec(),
            b"stderr-ok".to_vec(),
        )?;
        assert_eq!(published, outputs);

        // Remove local outputs and restore purely from the REAPI Unix socket.
        std::fs::remove_file(&out_small)?;
        std::fs::remove_file(&out_large)?;
        let restored = backend.restore(&action, &outputs, &optional, None)?;
        assert_eq!(restored.result.stdout_raw, b"stdout-ok");
        assert_eq!(restored.result.stderr_raw, b"stderr-ok");
        assert_eq!(std::fs::read(&out_small)?, small_bytes);
        assert_eq!(std::fs::read(&out_large)?, large_bytes);

        {
            let guard = server
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("mock state lock poisoned"))?;
            assert!(guard.batch_writes >= 1);
            assert!(guard.batch_reads >= 1);
            assert_eq!(guard.bytestream_writes, 1);
            assert_eq!(guard.bytestream_reads, 1);
            assert_eq!(guard.last_instance.as_deref(), Some("accache-ci"));
        }

        // Corrupt remote blob must fail restore without overwriting existing output.
        std::fs::write(&out_small, b"preserve-on-corrupt")?;
        server
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock state lock poisoned"))?
            .corrupt_next_read = true;
        assert!(backend.restore(&action, &outputs, &optional, None).is_err());
        assert_eq!(std::fs::read(&out_small)?, b"preserve-on-corrupt");
        Ok(())
    }

    #[test]
    fn reapi_unix_backend_uses_l1_mirror_and_falls_back_to_remote() -> anyhow::Result<()> {
        use std::collections::BTreeSet;

        use super::PublicationOutputs;
        use crate::{model::hash, proto::Digest, reapi_unix::test_support::MockReapiServer};

        let temporary = tempfile::tempdir()?;
        let socket_path = temporary.path().join("reapi-l1.sock");
        let server = MockReapiServer::start(&socket_path)?;

        let l1_dir = temporary.path().join("l1-cache");
        let state_dir = temporary.path().join("state");
        let backend = Backend::with_reapi_unix(
            socket_path,
            String::new(),
            Some(l1_dir.clone()),
            Some(state_dir),
        )?;

        let out_file = temporary.path().join("unit.o");
        std::fs::write(&out_file, b"l1-and-remote-bytes")?;
        let outputs = vec![out_file.to_string_lossy().into_owned()];
        let optional = BTreeSet::new();
        let action = Digest {
            hash: hash(b"l1-fallback-action"),
            size_bytes: 18,
        };

        backend.publish(
            &action,
            PublicationOutputs {
                fixed: &outputs,
                optional: &optional,
                dynamic: None,
                generated: &[],
            },
            Vec::new(),
            Vec::new(),
        )?;

        // First restore should hit L1 disk without issuing remote CAS reads.
        std::fs::remove_file(&out_file)?;
        backend.restore(&action, &outputs, &optional, None)?;
        assert_eq!(std::fs::read(&out_file)?, b"l1-and-remote-bytes");
        assert_eq!(
            server
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?
                .batch_reads,
            0,
            "L1 mirror should serve restore without remote CAS read"
        );

        // Evict L1 disk mirror; restore must read through from remote REAPI and repopulate L1.
        std::fs::remove_dir_all(l1_dir.join("ac"))?;
        std::fs::remove_dir_all(l1_dir.join("cas"))?;
        std::fs::remove_file(&out_file)?;
        backend.restore(&action, &outputs, &optional, None)?;
        assert_eq!(std::fs::read(&out_file)?, b"l1-and-remote-bytes");
        assert_eq!(
            server
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?
                .batch_reads,
            1,
            "L1 eviction should fall back to remote REAPI CAS"
        );
        assert!(
            backend
                .read_local_blob(&hash(b"l1-and-remote-bytes"))?
                .is_some(),
            "remote read should repopulate L1 CAS mirror"
        );
        Ok(())
    }
}
