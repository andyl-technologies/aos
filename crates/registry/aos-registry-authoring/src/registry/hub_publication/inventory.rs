//! Inventories and pins publication files while validating paths, hashes, and size limits.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

use anyhow::{Context as _, Result};
use aos_hub_client::hub_types;

use crate::registry::publication_surface::{copy_and_hash_exact, read_pinned_exact};

/// Keeps the admitted publication manifest with its pinned root directory handle.
pub struct PinnedPublication {
    /// Admitted manifest used to begin the staged publication.
    pub request: hub_types::BeginRegistryPublicationRequest,
    /// Directory handle used to open objects beneath the admitted root.
    pub root: std::os::fd::OwnedFd,
}

// A complete multi-platform package origin includes immutable Git/index
// objects, native companions, and paired narinfo/NAR cache objects. Full
// four-platform releases exceed sixty thousand files, so keep admission
// bounded at a capacity that leaves useful headroom for catalog and history
// growth between releases.
/// Bounds the number of objects admitted into one publication.
pub const MAX_PUBLICATION_OBJECTS: usize = aos_hub_api::limits::MAX_PUBLICATION_OBJECTS;

// Entries include directories. A valid `MAX_PUBLICATION_OBJECTS` (300,000)
// surface needs additional room for its directory structure without relaxing
// the object limit.
const MAX_PUBLICATION_ENTRIES: usize = MAX_PUBLICATION_OBJECTS + 50_000;

const MAX_PUBLICATION_PATH_BYTES: usize = 512;

const MAX_PUBLICATION_DIRECTORY_DEPTH: usize = 32;

const MAX_PUBLICATION_MANIFEST_BYTES: usize = 128 * 1024 * 1024;

// Bound both worker threads and queued open file descriptors so 60,000+ file
// inventories never approach conservative RLIMIT_NOFILE limits.
const MAX_INVENTORY_WORKERS: usize = 16;

const INVENTORY_QUEUE_DEPTH_PER_WORKER: usize = 4;

fn default_inventory_workers() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_INVENTORY_WORKERS)
}

/// Inventories a publication root and validates the complete object set.
///
/// # Errors
///
/// Returns an error if files cannot be read or violate publication path, size, or hash rules.
pub fn publication_from_root(root: &std::path::Path, registry: &str) -> Result<PinnedPublication> {
    publication_from_root_with_workers(root, registry, default_inventory_workers())
}

fn publication_from_root_with_workers(
    root: &std::path::Path,
    registry: &str,
    workers: usize,
) -> Result<PinnedPublication> {
    use sha2::{Digest as _, Sha256};

    let root = open_publication_root(root)?;
    let objects = collect_publication_objects(&root, workers)?;
    validate_publication_pack_indexes(&root, &objects, workers)?;
    validate_publication_nar_urls(&root, &objects, workers)?;
    let refs_object = objects
        .get("info/refs")
        .context("publication surface has no info/refs")?;
    anyhow::ensure!(
        refs_object.byte_size <= 4 * 1024 * 1024,
        "publication info/refs exceeds its 4194304 byte limit"
    );
    let refs_file = snapshot_publication_object(&root, refs_object)?;
    let refs = read_pinned_exact(refs_file, "info/refs", 4 * 1024 * 1024)?;
    let refs_digest = format!("{:x}", Sha256::digest(&refs));
    let head_object = objects
        .get("HEAD")
        .context("publication surface has no HEAD")?;
    anyhow::ensure!(
        head_object.byte_size <= 4096,
        "publication HEAD exceeds its 4096 byte limit"
    );
    let head_file = snapshot_publication_object(&root, head_object)?;
    let head = read_pinned_exact(head_file, "HEAD", 4096)?;
    let default_commit = publication_default_commit(&head, &refs)?;
    let objects = publication_inputs(&objects)?;
    let generation = publication_generation(&objects)?;

    Ok(PinnedPublication {
        request: hub_types::BeginRegistryPublicationRequest {
            registry: registry.into(),
            generation,
            refs_digest,
            default_commit,
            parent_publication_id: String::new(),
            objects,
        },
        root,
    })
}

fn validate_publication_pack_indexes(
    root: &std::os::fd::OwnedFd,
    objects: &BTreeMap<String, hub_types::RegistryPublicationObjectInput>,
    workers: usize,
) -> Result<()> {
    let index_paths: Vec<&String> = objects
        .keys()
        .filter(|path| aos_registry_client::registry::surface_keymap::is_git_pack_index_path(path))
        .collect();
    parallel_try_for_each(&index_paths, workers, |path| {
        let companion = aos_registry_client::registry::pack_index::companion_pack_path(path)
            .with_context(|| format!("deriving companion pack path for {path}"))?;
        let index_object = objects
            .get(path.as_str())
            .with_context(|| format!("publication pack index missing from inventory: {path}"))?;
        let pack_object = objects
            .get(&companion)
            .with_context(|| format!("publication pack index has no companion pack: {path}"))?;
        let index_file = snapshot_publication_object(root, index_object)?;
        let index = read_pinned_exact(
            index_file,
            path,
            aos_registry_client::registry::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES,
        )?;
        let pack_file = snapshot_publication_object(root, pack_object)?;
        let pack = read_pinned_exact(
            pack_file,
            &companion,
            aos_registry_client::registry::pack_index::MAX_PUBLISHED_PACK_BYTES,
        )?;
        aos_registry_client::registry::pack_index::validate_against_pack(path, &index, &pack)
            .with_context(|| format!("validating publication pack/index pair {path}"))?;
        Ok(())
    })
}

fn validate_publication_nar_urls(
    root: &std::os::fd::OwnedFd,
    objects: &BTreeMap<String, hub_types::RegistryPublicationObjectInput>,
    workers: usize,
) -> Result<()> {
    use sha2::{Digest as _, Sha256};

    let narinfos: Vec<(&String, &hub_types::RegistryPublicationObjectInput)> = objects
        .iter()
        .filter(|(path, _)| path.ends_with(".narinfo"))
        .collect();
    parallel_try_for_each(&narinfos, workers, |(path, object)| {
        anyhow::ensure!(
            object.byte_size <= 1024 * 1024,
            "publication narinfo exceeds its 1048576 byte limit: {path}"
        );
        let file = open_publication_object(root, path)?;
        let bytes = read_pinned_exact(file, path, 1024 * 1024)?;
        let observed_size =
            i64::try_from(bytes.len()).context("publication narinfo size overflowed")?;
        anyhow::ensure!(
            observed_size == object.byte_size
                && format!("{:x}", Sha256::digest(&bytes)) == object.sha256,
            "publication object changed after inventory: {path}"
        );
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("publication narinfo is not UTF-8: {path}"))?;
        let narinfo = aos_nar::info::parse(text)
            .with_context(|| format!("parsing publication narinfo {path}"))?;
        let file_hash = narinfo
            .file_hash
            .as_deref()
            .with_context(|| format!("publication narinfo has no FileHash: {path}"))?;
        let compression = match narinfo.compression.as_str() {
            "none" => aos_nar::cache::NarCompression::None,
            "zstd" => aos_nar::cache::NarCompression::Zstd,
            "xz" => aos_nar::cache::NarCompression::Xz,
            value => {
                anyhow::bail!("publication narinfo uses unsupported compression '{value}': {path}")
            }
        };
        let expected_url = aos_nar::cache::nar_url(&narinfo.store_path, file_hash, compression)
            .with_context(|| format!("publication narinfo FileHash is not SHA-256: {path}"))?;
        anyhow::ensure!(
            narinfo.url == expected_url,
            "publication narinfo URL does not identify its compressed FileHash: {path}"
        );
        let nar_object = objects.get(&expected_url).with_context(|| {
            format!("publication narinfo names missing NAR object {expected_url}: {path}")
        })?;
        let expected_sha256 = aos_nar::cache::canonical_sha256_hex(file_hash)
            .with_context(|| format!("publication narinfo FileHash is not SHA-256: {path}"))?;
        let expected_size = i64::try_from(
            narinfo
                .file_size
                .with_context(|| format!("publication narinfo has no FileSize: {path}"))?,
        )
        .with_context(|| format!("publication narinfo FileSize is too large: {path}"))?;
        anyhow::ensure!(
            nar_object.sha256 == expected_sha256 && nar_object.byte_size == expected_size,
            "publication NAR object does not match narinfo FileHash/FileSize: {path}"
        );
        Ok(())
    })
}

#[derive(Default)]
struct WalkState {
    entries: usize,
    admitted_paths: BTreeSet<String>,
}

struct InventoryTask {
    relative: String,
    file: std::fs::File,
}

fn collect_publication_objects(
    root: &std::os::fd::OwnedFd,
    workers: usize,
) -> Result<BTreeMap<String, hub_types::RegistryPublicationObjectInput>> {
    let workers = workers.max(1);
    let mut walk = WalkState::default();
    let collected = if workers <= 1 {
        let mut results = Vec::new();
        let _ = walk_publication_directory(root, "", 0, &mut walk, &mut |task| {
            results.push(publication_input(&task.relative, task.file)?);
            Ok(true)
        })?;
        results
    } else {
        run_bounded_inventory_pool(
            workers,
            |sender| {
                let _ = walk_publication_directory(root, "", 0, &mut walk, &mut |task| {
                    sender.push(task)
                })?;
                Ok(())
            },
            |task| publication_input(&task.relative, task.file),
        )?
    };

    let mut objects = BTreeMap::new();
    for object in collected {
        let path = object.path.clone();
        anyhow::ensure!(
            objects.insert(path.clone(), object).is_none(),
            "publication surface contains duplicate path {path}"
        );
    }
    Ok(objects)
}

fn walk_publication_directory(
    directory: &std::os::fd::OwnedFd,
    relative_directory: &str,
    depth: usize,
    walk: &mut WalkState,
    emit: &mut impl FnMut(InventoryTask) -> Result<bool>,
) -> Result<bool> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .context("publication path is not valid UTF-8")?
            .to_string();
        if name != "." && name != ".." {
            walk.entries = walk
                .entries
                .checked_add(1)
                .context("publication entry count overflowed")?;
            anyhow::ensure!(
                walk.entries <= MAX_PUBLICATION_ENTRIES,
                "publication surface exceeds the {MAX_PUBLICATION_ENTRIES} entry limit"
            );
            names.push(name);
        }
    }
    names.sort();
    for name in names {
        let descriptor = rustix::fs::openat(
            directory,
            name.as_str(),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .with_context(|| format!("opening publication path {name} without following links"))?;
        let file = std::fs::File::from(descriptor);
        let metadata = file
            .metadata()
            .with_context(|| format!("reading publication metadata {name}"))?;
        let relative = if relative_directory.is_empty() {
            name.clone()
        } else {
            format!("{relative_directory}/{name}")
        };
        anyhow::ensure!(
            relative.len() <= MAX_PUBLICATION_PATH_BYTES,
            "publication path exceeds the {MAX_PUBLICATION_PATH_BYTES} byte limit: {relative}"
        );
        if metadata.is_dir() {
            anyhow::ensure!(
                depth < MAX_PUBLICATION_DIRECTORY_DEPTH,
                "publication surface exceeds the {MAX_PUBLICATION_DIRECTORY_DEPTH} directory depth limit"
            );
            let descriptor = file.into();
            if !walk_publication_directory(&descriptor, &relative, depth + 1, walk, emit)? {
                return Ok(false);
            }
            continue;
        }
        anyhow::ensure!(
            metadata.is_file(),
            "publication surface contains non-file {relative}"
        );
        if let Some(digest) = relative.strip_prefix("oci/blobs/sha256/") {
            anyhow::ensure!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "OCI candidate path is not a canonical digest key: {relative}"
            );
            // Distribution admission owns repository membership and parsed
            // graph projections. Generic registry uploads cannot establish it.
            continue;
        }
        anyhow::ensure!(
            aos_registry_client::registry::surface_keymap::is_machine_path(&relative),
            "publication surface contains unsupported path {relative}"
        );
        anyhow::ensure!(
            walk.admitted_paths.len() < MAX_PUBLICATION_OBJECTS,
            "publication surface exceeds the {MAX_PUBLICATION_OBJECTS} object limit"
        );
        anyhow::ensure!(
            walk.admitted_paths.insert(relative.clone()),
            "publication surface contains duplicate path {relative}"
        );
        if !emit(InventoryTask { relative, file })? {
            return Ok(false);
        }
    }
    Ok(true)
}

struct PoolState<T, R> {
    queue: VecDeque<(usize, T)>,
    next_sequence: usize,
    closed: bool,
    first_error: Option<(usize, anyhow::Error)>,
    results: Vec<(usize, R)>,
}

struct BoundedInventoryPool<T, R> {
    capacity: usize,
    failed: AtomicBool,
    state: Mutex<PoolState<T, R>>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl<T, R> BoundedInventoryPool<T, R> {
    fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            failed: AtomicBool::new(false),
            state: Mutex::new(PoolState {
                queue: VecDeque::with_capacity(capacity),
                next_sequence: 0,
                closed: false,
                first_error: None,
                results: Vec::new(),
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    fn push(&self, task: T) -> Result<bool> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("publication inventory pool mutex poisoned"))?;
        while guard.queue.len() >= self.capacity
            && !guard.closed
            && !self.failed.load(Ordering::Acquire)
        {
            guard = self
                .not_full
                .wait(guard)
                .map_err(|_| anyhow::anyhow!("publication inventory pool mutex poisoned"))?;
        }
        if self.failed.load(Ordering::Acquire) || guard.closed {
            return Ok(false);
        }
        let sequence = guard.next_sequence;
        guard.next_sequence = sequence
            .checked_add(1)
            .context("publication inventory task sequence overflow")?;
        guard.queue.push_back((sequence, task));
        self.not_empty.notify_one();
        Ok(true)
    }

    fn pop(&self) -> Result<Option<(usize, T)>> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("publication inventory pool mutex poisoned"))?;
        loop {
            if self.failed.load(Ordering::Acquire) {
                return Ok(None);
            }
            if let Some(item) = guard.queue.pop_front() {
                self.not_full.notify_one();
                return Ok(Some(item));
            }
            if guard.closed {
                return Ok(None);
            }
            guard = self
                .not_empty
                .wait(guard)
                .map_err(|_| anyhow::anyhow!("publication inventory pool mutex poisoned"))?;
        }
    }

    fn record_result(&self, sequence: usize, value: R) {
        if let Ok(mut guard) = self.state.lock() {
            guard.results.push((sequence, value));
        }
    }

    fn record_error(&self, sequence: usize, error: anyhow::Error) {
        self.failed.store(true, Ordering::Release);
        if let Ok(mut guard) = self.state.lock() {
            let replace = guard
                .first_error
                .as_ref()
                .is_none_or(|(existing, _)| sequence < *existing);
            if replace {
                guard.first_error = Some((sequence, error));
            }
            // Drop queued tasks immediately so open file descriptors are released.
            guard.queue.clear();
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.closed = true;
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

struct ClosePoolOnDrop<'a, T, R>(&'a BoundedInventoryPool<T, R>);

impl<T, R> Drop for ClosePoolOnDrop<'_, T, R> {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn run_bounded_inventory_pool<T, R, P, W>(workers: usize, produce: P, work: W) -> Result<Vec<R>>
where
    T: Send,
    R: Send,
    P: FnOnce(&BoundedInventoryPool<T, R>) -> Result<()>,
    W: Fn(T) -> Result<R> + Sync,
{
    let workers = workers.max(1);
    let capacity = workers.saturating_mul(INVENTORY_QUEUE_DEPTH_PER_WORKER);
    let pool = BoundedInventoryPool::<T, R>::new(capacity);

    let produce_result = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let pool_ref = &pool;
            let work_ref = &work;
            handles.push(scope.spawn(move || {
                loop {
                    match pool_ref.pop() {
                        Ok(Some((sequence, task))) => match work_ref(task) {
                            Ok(result) => pool_ref.record_result(sequence, result),
                            Err(error) => {
                                pool_ref.record_error(sequence, error);
                                break;
                            }
                        },
                        Ok(None) => break,
                        Err(error) => {
                            pool_ref.record_error(usize::MAX, error);
                            break;
                        }
                    }
                }
            }));
        }

        let producer_outcome = {
            let _close_guard = ClosePoolOnDrop(&pool);
            produce(&pool)
        };

        for handle in handles {
            if handle.join().is_err() {
                pool.record_error(
                    usize::MAX,
                    anyhow::anyhow!("publication inventory worker thread panicked"),
                );
            }
        }
        producer_outcome
    });

    let mut state = pool
        .state
        .into_inner()
        .map_err(|_| anyhow::anyhow!("publication inventory pool mutex poisoned"))?;

    produce_result?;
    if let Some((_, worker_error)) = state.first_error.take() {
        return Err(worker_error);
    }

    state.results.sort_by_key(|(sequence, _)| *sequence);
    Ok(state.results.into_iter().map(|(_, value)| value).collect())
}

fn parallel_try_for_each<T, F>(items: &[T], workers: usize, work: F) -> Result<()>
where
    T: Sync,
    F: Fn(&T) -> Result<()> + Sync,
{
    if items.len() <= 1 || workers <= 1 {
        for item in items {
            work(item)?;
        }
        return Ok(());
    }

    let worker_count = workers.min(items.len());
    let next_index = std::sync::atomic::AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let first_error = Mutex::new(Option::<(usize, anyhow::Error)>::None);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let next_ref = &next_index;
            let failed_ref = &failed;
            let error_ref = &first_error;
            let work_ref = &work;
            handles.push(scope.spawn(move || {
                loop {
                    if failed_ref.load(Ordering::Acquire) {
                        break;
                    }
                    let index = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    if let Err(error) = work_ref(item) {
                        failed_ref.store(true, Ordering::Release);
                        if let Ok(mut guard) = error_ref.lock()
                            && guard.as_ref().is_none_or(|(existing, _)| index < *existing)
                        {
                            *guard = Some((index, error));
                        }
                        break;
                    }
                }
            }));
        }

        for handle in handles {
            if handle.join().is_err() {
                failed.store(true, Ordering::Release);
                if let Ok(mut guard) = first_error.lock()
                    && guard.is_none()
                {
                    *guard = Some((
                        usize::MAX,
                        anyhow::anyhow!("publication validation worker thread panicked"),
                    ));
                }
            }
        }
    });

    if let Some((_, error)) = first_error
        .into_inner()
        .map_err(|_| anyhow::anyhow!("publication validation error mutex poisoned"))?
    {
        return Err(error);
    }
    Ok(())
}

fn open_publication_root(path: &std::path::Path) -> Result<std::os::fd::OwnedFd> {
    let descriptor = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| {
        format!(
            "opening publication root {} without following links",
            path.display()
        )
    })?;
    let metadata = std::fs::File::from(descriptor.try_clone()?).metadata()?;
    anyhow::ensure!(metadata.is_dir(), "publication root is not a directory");
    Ok(descriptor)
}

fn publication_inputs(
    objects: &std::collections::BTreeMap<String, hub_types::RegistryPublicationObjectInput>,
) -> Result<Vec<hub_types::RegistryPublicationObjectInput>> {
    anyhow::ensure!(!objects.is_empty(), "publication surface is empty");
    Ok(objects.values().cloned().collect())
}

fn publication_input(
    relative: &str,
    mut file: std::fs::File,
) -> Result<hub_types::RegistryPublicationObjectInput> {
    use std::io::{Seek as _, SeekFrom};

    let metadata = file
        .metadata()
        .with_context(|| format!("reading pinned publication object {relative}"))?;
    if aos_registry_client::registry::surface_keymap::is_loose_git_object_path(relative) {
        anyhow::ensure!(
            metadata.len() <= aos_registry_client::registry::MAX_PUBLISHED_LOOSE_OBJECT_BYTES,
            "loose Git object {relative} exceeds the {}-byte publication limit",
            aos_registry_client::registry::MAX_PUBLISHED_LOOSE_OBJECT_BYTES
        );
    }
    if aos_registry_client::registry::surface_keymap::is_git_pack_index_path(relative) {
        let bytes = read_pinned_exact(
            file.try_clone()?,
            relative,
            aos_registry_client::registry::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES,
        )?;
        aos_registry_client::registry::pack_index::validate(relative, &bytes)
            .with_context(|| format!("validating publication pack index {relative}"))?;
    }
    if aos_registry_client::registry::surface_keymap::is_git_pack_path(relative) {
        anyhow::ensure!(
            metadata.len() <= aos_registry_client::registry::pack_index::MAX_PUBLISHED_PACK_BYTES,
            "Git pack {relative} exceeds the {}-byte publication limit",
            aos_registry_client::registry::pack_index::MAX_PUBLISHED_PACK_BYTES
        );
    }
    file.seek(SeekFrom::Start(0))?;
    let digest = copy_and_hash_exact(&mut file, &mut std::io::sink(), metadata.len(), relative)?;
    let after = file
        .metadata()
        .with_context(|| format!("rechecking pinned publication object {relative}"))?;
    anyhow::ensure!(
        metadata.len() == after.len() && metadata.modified().ok() == after.modified().ok(),
        "publication object changed while it was hashed: {relative}"
    );
    Ok(hub_types::RegistryPublicationObjectInput {
        path: relative.to_string(),
        sha256: digest,
        byte_size: i64::try_from(metadata.len()).context("publication object is too large")?,
        kind: if aos_registry_client::registry::surface_keymap::cache_control(relative)
            == aos_registry_client::registry::surface_keymap::MUTABLE_CACHE_CONTROL
        {
            "mutable_pointer"
        } else {
            "immutable"
        }
        .into(),
        media_type: aos_registry_client::registry::surface_keymap::content_type(relative).into(),
    })
}

/// Derives the publication generation: the SHA-256 of every object's identity tuple.
///
/// # Errors
///
/// Returns an error if the identity tuples cannot be encoded.
pub fn publication_generation(
    objects: &[hub_types::RegistryPublicationObjectInput],
) -> Result<String> {
    use sha2::{Digest as _, Sha256};

    let canonical = objects
        .iter()
        .map(|object| {
            (
                &object.path,
                &object.sha256,
                object.byte_size,
                &object.kind,
                &object.media_type,
            )
        })
        .collect::<Vec<_>>();
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&canonical)?)
    ))
}

/// Checks a supplied manifest against the pinned publication inventory.
///
/// # Errors
///
/// Returns an error if inventory validation fails or the supplied manifest differs.
pub fn pinned_publication_from_root(
    root: &std::path::Path,
    mut request: hub_types::BeginRegistryPublicationRequest,
) -> Result<PinnedPublication> {
    let root = open_publication_root(root)?;
    let objects = collect_publication_objects(&root, default_inventory_workers())?;
    let actual = publication_inputs(&objects)?;
    request
        .objects
        .sort_by(|left, right| left.path.cmp(&right.path));
    anyhow::ensure!(
        request
            .objects
            .windows(2)
            .all(|objects| objects[0].path != objects[1].path),
        "publication manifest contains duplicate paths"
    );
    let declared = serde_json::to_vec(&request.objects)?;
    let actual = serde_json::to_vec(&actual)?;
    anyhow::ensure!(
        declared == actual,
        "publication manifest does not exactly match the pinned surface"
    );
    Ok(PinnedPublication { request, root })
}

/// Opens a relative ordinary file beneath the retained inventory root.
///
/// # Errors
/// Refuses malformed path components, symlink traversal and nonregular files.
pub(super) fn open_publication_object(
    root: &std::os::fd::OwnedFd,
    relative: &str,
) -> Result<std::fs::File> {
    let mut directory = root.try_clone()?;
    let mut components = relative.split('/').peekable();
    while let Some(component) = components.next() {
        anyhow::ensure!(
            !component.is_empty() && component != "." && component != "..",
            "publication path is not a portable relative path: {relative}"
        );
        let mut flags =
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW;
        if components.peek().is_some() {
            flags |= rustix::fs::OFlags::DIRECTORY;
        }
        let descriptor =
            rustix::fs::openat(&directory, component, flags, rustix::fs::Mode::empty())
                .with_context(|| {
                    format!("opening publication path {relative} without following links")
                })?;
        if components.peek().is_some() {
            directory = descriptor;
        } else {
            let file = std::fs::File::from(descriptor);
            anyhow::ensure!(
                file.metadata()?.is_file(),
                "publication object is not a file"
            );
            return Ok(file);
        }
    }
    anyhow::bail!("publication object path is empty")
}

/// Copies and hashes an admitted object into a bounded upload snapshot.
///
/// # Errors
///
/// Returns an error if the file cannot be copied or differs from its admitted size or hash.
pub fn snapshot_publication_object(
    root: &std::os::fd::OwnedFd,
    expected: &hub_types::RegistryPublicationObjectInput,
) -> Result<std::fs::File> {
    use std::io::{Seek as _, SeekFrom};

    let mut source = open_publication_object(root, &expected.path)?;
    let mut snapshot = tempfile::tempfile().context("creating publication object snapshot")?;
    let expected_size = u64::try_from(expected.byte_size)
        .context("publication object has a negative declared size")?;
    let digest = copy_and_hash_exact(&mut source, &mut snapshot, expected_size, &expected.path)?;
    anyhow::ensure!(
        digest == expected.sha256,
        "publication object changed after inventory: {}",
        expected.path
    );
    snapshot.seek(SeekFrom::Start(0))?;
    Ok(snapshot)
}

/// Resolves the default-branch commit named by `HEAD`, through `info/refs` for a symref.
///
/// # Errors
///
/// Returns an error for non-UTF-8 input, an unresolvable symref, or a commit
/// that is not a lowercase SHA-256 object id.
pub fn publication_default_commit(head: &[u8], refs: &[u8]) -> Result<String> {
    let head = std::str::from_utf8(head)
        .context("HEAD is not UTF-8")?
        .trim();
    let commit = if let Some(reference) = head.strip_prefix("ref: ") {
        let refs = std::str::from_utf8(refs).context("info/refs is not UTF-8")?;
        refs.lines()
            .filter_map(|line| line.split_once('\t'))
            .find_map(|(oid, name)| (name == reference).then_some(oid))
            .with_context(|| format!("HEAD reference {reference} is absent from info/refs"))?
    } else {
        head
    };
    anyhow::ensure!(
        commit.len() == 64
            && commit
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "publication HEAD does not resolve to a lowercase SHA-256 commit"
    );
    Ok(commit.into())
}

/// Loads a publication manifest and binds it to the requested registry.
///
/// # Errors
///
/// Returns an error if the manifest cannot be read or decoded.
pub fn publication_manifest_request(
    manifest: &std::path::Path,
    registry: &str,
) -> Result<hub_types::BeginRegistryPublicationRequest> {
    let bytes = aos_fs::read_regular(
        manifest,
        aos_fs::RegularReadOptions::follow(MAX_PUBLICATION_MANIFEST_BYTES),
    )
    .with_context(|| format!("reading publication manifest {}", manifest.display()))?;
    let mut request: hub_types::BeginRegistryPublicationRequest =
        serde_json::from_slice(&bytes).context("decoding publication manifest")?;
    if !request.registry.is_empty() && request.registry != registry {
        anyhow::bail!("manifest registry does not match the command registry");
    }
    request.registry = registry.to_string();
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::hub_publication::publication_objects_in_upload_order;

    #[test]
    fn publication_surface_derives_a_complete_stable_request() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        std::fs::create_dir_all(root.join("objects/aa")).unwrap();
        std::fs::create_dir_all(root.join("channels/stable")).unwrap();
        let commit = "a".repeat(64);
        std::fs::write(root.join("HEAD"), "ref: refs/heads/stable\n").unwrap();
        std::fs::write(
            root.join("info/refs"),
            format!("{commit}\trefs/heads/stable\n"),
        )
        .unwrap();
        std::fs::write(root.join("objects/aa/object"), b"object").unwrap();
        std::fs::write(root.join("channels/stable/00"), b"pointer").unwrap();

        let pinned = publication_from_root(root, "andyl/main").unwrap();
        let first_generation = pinned.request.generation.clone();
        let first_refs_digest = pinned.request.refs_digest.clone();
        let request = pinned.request;
        assert_eq!(request.registry, "andyl/main");
        assert_eq!(request.default_commit, commit);
        assert_ne!(request.generation, request.refs_digest);
        assert_eq!(request.generation.len(), 64);
        assert_eq!(request.objects.len(), 4);
        assert_eq!(request.objects[0].path, "HEAD");
        assert_eq!(request.objects[0].kind, "mutable_pointer");
        assert_eq!(request.objects[2].path, "info/refs");
        assert_eq!(request.objects[2].kind, "mutable_pointer");
        assert_eq!(request.objects[3].path, "objects/aa/object");
        assert_eq!(request.objects[3].kind, "immutable");

        std::fs::write(root.join("objects/aa/object"), b"replacement object").unwrap();
        let replacement = publication_from_root(root, "andyl/main").unwrap();
        assert_eq!(replacement.request.refs_digest, first_refs_digest);
        assert_ne!(replacement.request.generation, first_generation);
    }

    #[test]
    fn publication_object_contract_matches_delivery_path_contract() {
        use sha2::Digest as _;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        std::fs::create_dir_all(root.join("objects/info")).unwrap();
        std::fs::create_dir_all(root.join("web/packages")).unwrap();
        std::fs::create_dir_all(root.join("nar")).unwrap();
        let commit = "e".repeat(64);
        std::fs::write(root.join("HEAD"), format!("{commit}\n")).unwrap();
        std::fs::write(root.join("info/refs"), b"").unwrap();
        for path in [
            "nix-cache-info",
            "index.html",
            "objects/info/packs",
            "web/config.json",
            "web/index.json",
            "web/packages/aos.json",
        ] {
            std::fs::write(root.join(path), path.as_bytes()).unwrap();
        }
        let nar = b"compressed-nar";
        let file_hash = format!("sha256:{:x}", sha2::Sha256::digest(nar));
        let nar_url = aos_nar::cache::nar_url(
            "/nix/store/hash-package",
            &file_hash,
            aos_nar::cache::NarCompression::Zstd,
        )
        .unwrap();
        std::fs::write(root.join(&nar_url), nar).unwrap();
        std::fs::write(
            root.join("hash.narinfo"),
            format!(
                "StorePath: /nix/store/hash-package\nURL: {nar_url}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {}\nNarHash: sha256:nar\nNarSize: 99\n",
                nar.len()
            ),
        )
        .unwrap();

        let pinned = publication_from_root(root, "andyl/main").unwrap();
        for object in &pinned.request.objects {
            let expected =
                if aos_registry_client::registry::surface_keymap::cache_control(&object.path)
                    == aos_registry_client::registry::surface_keymap::MUTABLE_CACHE_CONTROL
                {
                    "mutable_pointer"
                } else {
                    "immutable"
                };
            assert_eq!(object.kind, expected, "{}", object.path);
            assert_eq!(
                object.media_type,
                aos_registry_client::registry::surface_keymap::content_type(&object.path),
                "{}",
                object.path
            );
        }
        assert_eq!(
            pinned
                .request
                .objects
                .iter()
                .find(|object| object.path == "hash.narinfo")
                .unwrap()
                .kind,
            "mutable_pointer"
        );
    }

    #[test]
    fn publication_rejects_nar_urls_that_do_not_identify_file_hash() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        std::fs::create_dir_all(root.join("objects/aa")).unwrap();
        std::fs::create_dir_all(root.join("nar")).unwrap();
        let commit = "a".repeat(64);
        std::fs::write(root.join("HEAD"), format!("{commit}\n")).unwrap();
        std::fs::write(root.join("info/refs"), b"").unwrap();
        std::fs::write(root.join("objects/aa/object"), b"object").unwrap();
        std::fs::write(root.join("nar/hash-sha256-nar.nar.zst"), b"payload").unwrap();
        std::fs::write(
            root.join("hash.narinfo"),
            "StorePath: /nix/store/hash-package\nURL: nar/hash-sha256-nar.nar.zst\nCompression: zstd\nFileHash: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nFileSize: 7\nNarHash: sha256:nar\nNarSize: 9\n",
        )
        .unwrap();

        let error = publication_from_root(root, "andyl/main").err().unwrap();
        assert!(
            error
                .to_string()
                .contains("does not identify its compressed FileHash")
        );
    }

    #[test]
    fn publication_uploads_immutable_objects_before_pointers() {
        let object = |path: &str, kind: &str| hub_types::RegistryPublicationObject {
            path: path.into(),
            kind: kind.into(),
            ..Default::default()
        };
        let publication = hub_types::RegistryPublication {
            objects: vec![
                object("HEAD", "mutable_pointer"),
                object("objects/aa/object", "immutable"),
                object("info/refs", "mutable_pointer"),
                object("nar/package.nar.zst", "immutable"),
            ],
            ..Default::default()
        };

        let paths = publication_objects_in_upload_order(&publication)
            .into_iter()
            .map(|object| object.path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            [
                "objects/aa/object",
                "nar/package.nar.zst",
                "HEAD",
                "info/refs"
            ]
        );
    }

    #[test]
    fn publication_upload_snapshot_rejects_post_inventory_changes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        let commit = "c".repeat(64);
        std::fs::write(root.join("HEAD"), format!("{commit}\n")).unwrap();
        std::fs::write(root.join("info/refs"), b"").unwrap();
        std::fs::write(root.join("index.html"), b"reviewed").unwrap();
        let pinned = publication_from_root(root, "andyl/main").unwrap();
        let expected = pinned
            .request
            .objects
            .iter()
            .find(|object| object.path == "index.html")
            .unwrap();

        std::fs::write(root.join("index.html"), b"changed").unwrap();

        assert!(snapshot_publication_object(&pinned.root, expected).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_source_retains_original_inode_and_refuses_replaced_or_linked_inventory() {
        use sha2::Digest as _;
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        std::fs::write(root.join("HEAD"), format!("{}\n", "a".repeat(64))).unwrap();
        std::fs::write(root.join("info/refs"), b"").unwrap();
        std::fs::write(root.join("index.html"), b"original").unwrap();
        let pinned = publication_from_root(root, "andyl/main").unwrap();
        let descriptor = open_publication_object(&pinned.root, "index.html").unwrap();
        std::fs::rename(root.join("index.html"), root.join("old-index")).unwrap();
        std::fs::write(root.join("index.html"), b"replaced").unwrap();
        let sha = hex::encode(sha2::Sha256::digest(b"original"));
        // Opening before replacement retains the original inode and exact bytes.
        let source = aos_transfer::direct_upload::AdmittedSource::admit(descriptor, 8, &sha, 1024)
            .await
            .unwrap();
        assert_eq!(source.sha256(), sha);
        // Reopening the current name cannot adopt changed inventory bytes.
        let replacement = open_publication_object(&pinned.root, "index.html").unwrap();
        assert!(
            aos_transfer::direct_upload::AdmittedSource::admit(replacement, 8, &sha, 1024)
                .await
                .is_err()
        );
        std::fs::remove_file(root.join("index.html")).unwrap();
        symlink(root.join("old-index"), root.join("index.html")).unwrap();
        assert!(open_publication_object(&pinned.root, "index.html").is_err());
    }

    #[test]
    fn publication_copy_is_bounded_by_the_declared_size() {
        let mut excess = std::io::Cursor::new(b"reviewed-extra");
        assert!(copy_and_hash_exact(&mut excess, &mut std::io::sink(), 8, "excess").is_err());

        let mut short = std::io::Cursor::new(b"short");
        assert!(copy_and_hash_exact(&mut short, &mut std::io::sink(), 8, "short").is_err());
    }

    #[test]
    fn publication_surface_rejects_excessive_directory_depth() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        let commit = "d".repeat(64);
        std::fs::write(root.join("HEAD"), format!("{commit}\n")).unwrap();
        std::fs::write(root.join("info/refs"), b"").unwrap();

        let mut directory = root.join("web");
        for _ in 0..=MAX_PUBLICATION_DIRECTORY_DEPTH {
            directory.push("nested");
        }
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("index.html"), b"too deep").unwrap();

        assert!(publication_from_root(root, "andyl/main").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn publication_surface_rejects_symlinks_and_unknown_paths() {
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info")).unwrap();
        let commit = "b".repeat(64);
        std::fs::write(root.join("HEAD"), format!("{commit}\n")).unwrap();
        std::fs::write(root.join("info/refs"), b"").unwrap();
        std::fs::write(root.join("operator-notes"), b"private").unwrap();
        assert!(publication_from_root(root, "andyl/main").is_err());

        std::fs::remove_file(root.join("operator-notes")).unwrap();
        symlink(root.join("HEAD"), root.join("index.html")).unwrap();
        assert!(publication_from_root(root, "andyl/main").is_err());
    }

    #[test]
    fn publication_scale_bounds_accommodate_multi_platform_releases() {
        assert_eq!(MAX_PUBLICATION_OBJECTS, 300_000);
        assert_eq!(MAX_PUBLICATION_ENTRIES, 350_000);
        assert!(MAX_PUBLICATION_ENTRIES > MAX_PUBLICATION_OBJECTS);
        assert_eq!(MAX_PUBLICATION_MANIFEST_BYTES, 128 * 1024 * 1024);
    }

    #[test]
    fn parallel_publication_inventory_matches_single_worker_byte_for_byte() -> Result<()> {
        use sha2::Digest as _;

        let temporary = tempfile::tempdir()?;
        let root = temporary.path();
        std::fs::create_dir_all(root.join("info"))?;
        std::fs::create_dir_all(root.join("objects/aa"))?;
        std::fs::create_dir_all(root.join("objects/bb"))?;
        std::fs::create_dir_all(root.join("nar"))?;
        std::fs::create_dir_all(root.join("web/packages"))?;
        let commit = "f".repeat(64);
        std::fs::write(root.join("HEAD"), format!("ref: refs/heads/stable\n"))?;
        std::fs::write(
            root.join("info/refs"),
            format!("{commit}\trefs/heads/stable\n"),
        )?;
        std::fs::write(root.join("nix-cache-info"), b"StoreDir: /nix/store\n")?;

        for idx in 0..48_u32 {
            let bucket = if idx % 2 == 0 { "aa" } else { "bb" };
            let obj_payload = format!("git-object-{idx:03}-").repeat((idx as usize % 9) + 1);
            std::fs::write(
                root.join(format!("objects/{bucket}/obj-{idx:03}")),
                obj_payload.as_bytes(),
            )?;
            std::fs::write(
                root.join(format!("web/packages/pkg-{idx:03}.json")),
                format!("{{\"name\":\"pkg-{idx:03}\"}}"),
            )?;

            let nar_bytes = format!("nar-payload-{idx:03}-").repeat(512);
            let file_hash = format!("sha256:{:x}", sha2::Sha256::digest(nar_bytes.as_bytes()));
            let store_hash = format!("{idx:032x}");
            let store_path = format!("/nix/store/{store_hash}-pkg-{idx:03}");
            let nar_url = aos_nar::cache::nar_url(
                &store_path,
                &file_hash,
                aos_nar::cache::NarCompression::Zstd,
            )?;
            std::fs::write(root.join(&nar_url), nar_bytes.as_bytes())?;
            std::fs::write(
                root.join(format!("{store_hash}.narinfo")),
                format!(
                    "StorePath: {store_path}\nURL: {nar_url}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {}\nNarHash: sha256:nar\nNarSize: 128\n",
                    nar_bytes.len()
                ),
            )?;
        }

        let sequential = publication_from_root_with_workers(root, "andyl/main", 1)?;
        let parallel = publication_from_root_with_workers(root, "andyl/main", 8)?;

        assert_eq!(
            serde_json::to_vec(&parallel.request)?,
            serde_json::to_vec(&sequential.request)?,
            "parallel inventory must match single-threaded inventory byte-for-byte"
        );
        assert!(
            parallel
                .request
                .objects
                .windows(2)
                .all(|pair| pair[0].path < pair[1].path),
            "inventory objects must remain strictly sorted by path"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn parallel_publication_inventory_fails_closed_on_symlinks_invalid_paths_and_tampered_narinfo()
    -> Result<()> {
        use sha2::Digest as _;
        use std::os::unix::fs::symlink;

        let make_valid_surface = |root: &std::path::Path| -> Result<String> {
            std::fs::create_dir_all(root.join("info"))?;
            std::fs::create_dir_all(root.join("nar"))?;
            let commit = "1".repeat(64);
            std::fs::write(root.join("HEAD"), format!("{commit}\n"))?;
            std::fs::write(root.join("info/refs"), b"")?;
            let nar = b"valid-compressed-nar";
            let file_hash = format!("sha256:{:x}", sha2::Sha256::digest(nar));
            let nar_url = aos_nar::cache::nar_url(
                "/nix/store/00000000000000000000000000000001-pkg",
                &file_hash,
                aos_nar::cache::NarCompression::Zstd,
            )?;
            std::fs::write(root.join(&nar_url), nar)?;
            std::fs::write(
                root.join("00000000000000000000000000000001.narinfo"),
                format!(
                    "StorePath: /nix/store/00000000000000000000000000000001-pkg\nURL: {nar_url}\nCompression: zstd\nFileHash: {file_hash}\nFileSize: {}\nNarHash: sha256:nar\nNarSize: 99\n",
                    nar.len()
                ),
            )?;
            Ok(nar_url)
        };

        // Tampered NAR bytes mismatching narinfo FileHash/FileSize must fail closed.
        let tampered = tempfile::tempdir()?;
        let nar_url = make_valid_surface(tampered.path())?;
        std::fs::write(tampered.path().join(&nar_url), b"corrupted-nar-bytes!")?;
        let err = publication_from_root_with_workers(tampered.path(), "andyl/main", 8)
            .err()
            .context("expected tampered NAR mismatch to fail")?;
        assert!(
            err.to_string()
                .contains("does not match narinfo FileHash/FileSize"),
            "unexpected error: {err:#}"
        );

        // Symlink inside surface must fail closed under parallel walk.
        let symlinked = tempfile::tempdir()?;
        let _ = make_valid_surface(symlinked.path())?;
        symlink(
            symlinked.path().join("HEAD"),
            symlinked.path().join("index.html"),
        )?;
        assert!(publication_from_root_with_workers(symlinked.path(), "andyl/main", 8).is_err());

        // Unsupported path inside surface must fail closed under parallel walk.
        let invalid = tempfile::tempdir()?;
        let _ = make_valid_surface(invalid.path())?;
        std::fs::write(invalid.path().join("secret.txt"), b"nope")?;
        let err = publication_from_root_with_workers(invalid.path(), "andyl/main", 8)
            .err()
            .context("expected invalid path to fail")?;
        assert!(
            err.to_string().contains("unsupported path"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
