//! Verified registry pack acquisition and decompression.

use anyhow::{Context, Result, bail, ensure};
use aos_archive::{ArchiveError, DecodeLimits};
use aos_registry_format::pack_index::{
    MAX_DECODED_PACK_BYTES, MAX_PUBLISHED_PACK_BYTES, MAX_PUBLISHED_PACK_INDEX_BYTES,
};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// Compression level used for the zstd transport wrapper.
pub const ZSTD_LEVEL: &str = "-22";
/// Long-distance window used by producer and consumer.
pub const ZSTD_LONG: &str = "27";

/// Maximum size accepted when loading a zstd decompression dictionary.
const MAX_ZSTD_DICT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum object entries permitted inside one published pack.
const MAX_PUBLISHED_PACK_OBJECTS: usize = 65_536;
/// Maximum number of full packs advertised in one release's `info/packs`.
const MAX_RELEASE_FULL_PACKS: usize = 64;

#[derive(Clone, Copy, Debug)]
struct PackLimits {
    max_pack_bytes: u64,
    max_index_bytes: u64,
    max_decoded_bytes: usize,
    max_objects: usize,
    max_packs: usize,
}

impl PackLimits {
    const PUBLISHED: Self = Self {
        max_pack_bytes: MAX_PUBLISHED_PACK_BYTES,
        max_index_bytes: MAX_PUBLISHED_PACK_INDEX_BYTES,
        max_decoded_bytes: MAX_DECODED_PACK_BYTES,
        max_objects: MAX_PUBLISHED_PACK_OBJECTS,
        max_packs: MAX_RELEASE_FULL_PACKS,
    };
}

#[derive(Clone, Debug)]
struct PackObject {
    oid: git2::Oid,
    kind_rank: u8,
    name: Option<String>,
    raw_size: usize,
}

struct BuiltPack {
    hash: String,
    pack_name: String,
    idx_name: String,
    pack_path: PathBuf,
    idx_path: PathBuf,
    pack_bytes: u64,
    idx_bytes: u64,
    object_count: usize,
}

/// Generate a single self-contained full pack over `release_commit`.
///
/// Prefer [`full_packs`] for production releases, which partitions large
/// release graphs into multiple bounded self-contained packs when a single
/// pack would exceed [`MAX_PUBLISHED_PACK_BYTES`].
///
/// # Errors
///
/// Returns an error if the commit cannot be resolved, the pack cannot be
/// built or written, or the release requires more than one bounded pack.
pub async fn full_pack(repo: &Path, release_commit: &str, out_dir: &Path) -> Result<PathBuf> {
    let packs = full_packs(repo, release_commit, out_dir).await?;
    match packs.as_slice() {
        [single] => Ok(single.clone()),
        [] => bail!("full-pack generation produced no packs"),
        many => bail!(
            "release {release_commit} requires {} bounded full packs; use full_packs instead",
            many.len()
        ),
    }
}

/// Generate one or more bounded, self-contained full packs covering everything
/// reachable from `release_commit`, returned in sorted filename order.
///
/// When the complete release fits within the publication pack limits, this
/// writes a single pack (preserving the fast single-pack layout). Otherwise it
/// deterministically partitions the reachable objects into disjoint chunks so
/// every generated `.pack`/`.idx` pair is self-contained (zero cross-pack
/// deltas) and strictly within [`MAX_PUBLISHED_PACK_BYTES`],
/// [`MAX_PUBLISHED_PACK_INDEX_BYTES`], and [`MAX_DECODED_PACK_BYTES`].
///
/// # Errors
///
/// Returns an error if the commit cannot be resolved, any pack cannot be built
/// or validated, a single object exceeds the publication pack limit, or the
/// release requires more than 64 packs.
pub async fn full_packs(repo: &Path, release_commit: &str, out_dir: &Path) -> Result<Vec<PathBuf>> {
    tokio::fs::create_dir_all(out_dir)
        .await
        .with_context(|| format!("creating {}", out_dir.display()))?;
    let repo = repo.to_path_buf();
    let commit = release_commit.to_string();
    let out_dir = out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        full_packs_blocking_with_limits(&repo, &commit, &out_dir, PackLimits::PUBLISHED)
    })
    .await
    .context("full-packs task panicked")?
}

/// Build one or more bounded self-contained packs of everything reachable from
/// `release_commit` using libgit2's pack builder and indexer.
fn full_packs_blocking_with_limits(
    repo: &Path,
    release_commit: &str,
    out_dir: &Path,
    limits: PackLimits,
) -> Result<Vec<PathBuf>> {
    let repository = git2::Repository::open(repo)
        .with_context(|| format!("opening git repository at {}", repo.display()))?;
    let oid = repository
        .revparse_single(release_commit)
        .with_context(|| format!("resolving {release_commit}"))?
        .peel_to_commit()
        .with_context(|| format!("{release_commit} is not a commit"))?
        .id();

    let single_stage = tempfile::Builder::new()
        .prefix(".full-pack-single-")
        .tempdir_in(out_dir)
        .with_context(|| format!("creating pack staging dir in {}", out_dir.display()))?;
    let single = write_pack_into(&repository, single_stage.path(), |builder| {
        let mut revwalk = repository.revwalk().context("creating revwalk")?;
        revwalk.push(oid).context("seeding pack revwalk")?;
        builder
            .insert_walk(&mut revwalk)
            .context("inserting objects into pack")
    })?;

    // Fast path: if the single pack fits the encoded/index/object limits and
    // uses the standard decoded bound enforced by `validate_against_pack`,
    // validate and return it without walking objects a second time.
    if single.pack_bytes <= limits.max_pack_bytes
        && single.idx_bytes <= limits.max_index_bytes
        && single.object_count <= limits.max_objects
        && limits.max_decoded_bytes >= aos_registry_format::pack_index::MAX_DECODED_PACK_BYTES
        && validate_built_pack(&single, limits, None).is_ok()
    {
        let installed = move_built_pack(&single, out_dir)?;
        return Ok(vec![installed]);
    }

    // Collect every reachable object once so chunks partition the exact same
    // graph as `insert_walk` with zero dropped objects and zero cross-pack
    // delta references.
    let objects = collect_reachable_objects(&repository, oid)?;
    ensure!(
        objects.len() == single.object_count,
        "reachable object walk found {} objects, but pack builder walked {}",
        objects.len(),
        single.object_count
    );

    let total_decoded_bytes = objects
        .iter()
        .try_fold(0usize, |acc, object| acc.checked_add(object.raw_size))
        .context("total reachable object size overflow")?;
    if single.pack_bytes <= limits.max_pack_bytes
        && single.idx_bytes <= limits.max_index_bytes
        && single.object_count <= limits.max_objects
        && total_decoded_bytes <= limits.max_decoded_bytes
        && validate_built_pack(&single, limits, Some(total_decoded_bytes)).is_ok()
    {
        let installed = move_built_pack(&single, out_dir)?;
        return Ok(vec![installed]);
    }
    drop(single_stage);
    let initial_chunks = target_chunk_count(&single, total_decoded_bytes, objects.len(), limits);
    let mut queue: VecDeque<Vec<PackObject>> =
        partition_objects(objects, initial_chunks, limits.max_objects).into();

    let mut installed_packs = Vec::new();
    let mut seen_names = BTreeSet::new();

    while let Some(chunk) = queue.pop_front() {
        ensure!(
            !chunk.is_empty(),
            "internal error: attempted to pack an empty object chunk"
        );
        let chunk_decoded = chunk
            .iter()
            .try_fold(0usize, |acc, object| acc.checked_add(object.raw_size))
            .context("pack chunk decoded size overflow")?;

        if chunk.len() > limits.max_objects || chunk_decoded > limits.max_decoded_bytes {
            if chunk.len() <= 1 {
                bail!(
                    "single git object {} ({chunk_decoded} bytes) exceeds publication pack limits",
                    chunk[0].oid
                );
            }
            let (left, right) = split_chunk(chunk);
            queue.push_front(right);
            queue.push_front(left);
            continue;
        }

        let chunk_stage = tempfile::Builder::new()
            .prefix(".full-pack-chunk-")
            .tempdir_in(out_dir)
            .with_context(|| format!("creating chunk staging dir in {}", out_dir.display()))?;
        let built = write_pack_into(&repository, chunk_stage.path(), |builder| {
            for object in &chunk {
                builder
                    .insert_object(object.oid, object.name.as_deref())
                    .with_context(|| format!("inserting {} into pack chunk", object.oid))?;
            }
            Ok(())
        })?;

        let within_sizes = built.pack_bytes <= limits.max_pack_bytes
            && built.idx_bytes <= limits.max_index_bytes
            && built.object_count <= limits.max_objects;
        let validation = if within_sizes {
            validate_built_pack(&built, limits, Some(chunk_decoded))
        } else {
            Err(anyhow::anyhow!(
                "pack chunk {} ({} pack bytes, {} idx bytes, {} objects) exceeds publication limits",
                built.pack_name,
                built.pack_bytes,
                built.idx_bytes,
                built.object_count
            ))
        };

        if let Err(error) = validation {
            if chunk.len() <= 1 {
                return Err(error).with_context(|| {
                    format!(
                        "single git object {} cannot fit within publication pack limits",
                        chunk[0].oid
                    )
                });
            }
            let (left, right) = split_chunk(chunk);
            queue.push_front(right);
            queue.push_front(left);
            continue;
        }

        ensure!(
            installed_packs.len() < limits.max_packs,
            "release {release_commit} requires more than {} bounded full packs",
            limits.max_packs
        );
        ensure!(
            seen_names.insert(built.pack_name.clone()),
            "bounded full-pack partitioning produced duplicate pack {}",
            built.pack_name
        );
        installed_packs.push(move_built_pack(&built, out_dir)?);
    }

    installed_packs.sort();
    ensure!(
        !installed_packs.is_empty(),
        "bounded full-pack partitioning produced no packs"
    );
    Ok(installed_packs)
}

fn write_pack_into(
    repository: &git2::Repository,
    stage_dir: &Path,
    populate: impl FnOnce(&mut git2::PackBuilder<'_>) -> Result<()>,
) -> Result<BuiltPack> {
    let mut builder = repository.packbuilder().context("creating pack builder")?;
    populate(&mut builder)?;
    builder
        .write(stage_dir, 0)
        .with_context(|| format!("writing full pack into {}", stage_dir.display()))?;
    let object_count = builder.object_count();
    let hash = builder
        .name()
        .context("reading full-pack name")?
        .ok_or_else(|| anyhow::anyhow!("libgit2 did not report a full-pack name"))?
        .to_string();
    let pack_name = format!("pack-{hash}.pack");
    let idx_name = format!("pack-{hash}.idx");
    let pack_path = stage_dir.join(&pack_name);
    let idx_path = stage_dir.join(&idx_name);
    if !pack_path.exists() {
        bail!(
            "libgit2 indexed full pack but did not write {}",
            pack_path.display()
        );
    }
    if !idx_path.exists() {
        bail!(
            "libgit2 indexed full pack but did not write {}",
            idx_path.display()
        );
    }
    let pack_bytes = std::fs::metadata(&pack_path)
        .with_context(|| format!("stat {}", pack_path.display()))?
        .len();
    let idx_bytes = std::fs::metadata(&idx_path)
        .with_context(|| format!("stat {}", idx_path.display()))?
        .len();
    Ok(BuiltPack {
        hash,
        pack_name,
        idx_name,
        pack_path,
        idx_path,
        pack_bytes,
        idx_bytes,
        object_count,
    })
}

fn validate_built_pack(
    built: &BuiltPack,
    limits: PackLimits,
    known_decoded_bytes: Option<usize>,
) -> Result<()> {
    ensure!(
        built.pack_bytes <= limits.max_pack_bytes,
        "pack {} ({} bytes) exceeds {} byte limit",
        built.pack_name,
        built.pack_bytes,
        limits.max_pack_bytes
    );
    ensure!(
        built.idx_bytes <= limits.max_index_bytes,
        "pack index {} ({} bytes) exceeds {} byte limit",
        built.idx_name,
        built.idx_bytes,
        limits.max_index_bytes
    );
    ensure!(
        built.object_count <= limits.max_objects,
        "pack {} ({} objects) exceeds {} object limit",
        built.pack_name,
        built.object_count,
        limits.max_objects
    );
    if let Some(decoded) = known_decoded_bytes {
        ensure!(
            decoded <= limits.max_decoded_bytes,
            "pack {} ({decoded} decoded bytes) exceeds {} byte limit",
            built.pack_name,
            limits.max_decoded_bytes
        );
    }

    // Production AOS registries use SHA-256 object format (64-hex pack hashes);
    // run full semantic pack/index validation (including decoded byte budget
    // and self-containment with no external delta bases).
    if built.hash.len() == 64 {
        let idx_raw = std::fs::read(&built.idx_path)
            .with_context(|| format!("reading {}", built.idx_path.display()))?;
        let pack_raw = std::fs::read(&built.pack_path)
            .with_context(|| format!("reading {}", built.pack_path.display()))?;
        let relative = format!("objects/pack/{}", built.idx_name);
        aos_registry_format::pack_index::validate_against_pack(&relative, &idx_raw, &pack_raw)
            .with_context(|| format!("validating {}", built.pack_name))?;
    }
    Ok(())
}

fn move_built_pack(built: &BuiltPack, out_dir: &Path) -> Result<PathBuf> {
    let dest_idx = out_dir.join(&built.idx_name);
    let dest_pack = out_dir.join(&built.pack_name);
    std::fs::rename(&built.idx_path, &dest_idx).with_context(|| {
        format!(
            "installing pack index {} -> {}",
            built.idx_path.display(),
            dest_idx.display()
        )
    })?;
    std::fs::rename(&built.pack_path, &dest_pack).with_context(|| {
        format!(
            "installing pack {} -> {}",
            built.pack_path.display(),
            dest_pack.display()
        )
    })?;
    Ok(dest_pack)
}

fn collect_reachable_objects(
    repository: &git2::Repository,
    commit_oid: git2::Oid,
) -> Result<Vec<PackObject>> {
    let odb = repository.odb().context("opening object database")?;
    let mut seen = HashSet::new();
    let mut objects = Vec::new();

    let mut revwalk = repository.revwalk().context("creating revwalk")?;
    revwalk.push(commit_oid).context("seeding revwalk")?;

    for commit_id in revwalk {
        let commit_id = commit_id.context("walking reachable commits")?;
        record_object(&odb, &mut seen, &mut objects, commit_id, 0, None)?;
        let commit = repository
            .find_commit(commit_id)
            .with_context(|| format!("reading commit {commit_id}"))?;

        let mut tree_stack = vec![(commit.tree_id(), String::new())];
        while let Some((tree_id, prefix)) = tree_stack.pop() {
            if seen.contains(&tree_id) {
                continue;
            }
            let tree_name = (!prefix.is_empty()).then_some(prefix.clone());
            record_object(&odb, &mut seen, &mut objects, tree_id, 1, tree_name)?;

            let tree = repository
                .find_tree(tree_id)
                .with_context(|| format!("reading tree {tree_id}"))?;
            for entry in tree.iter() {
                let child_path = match (prefix.is_empty(), entry.name().ok()) {
                    (true, Some(name)) => name.to_owned(),
                    (false, Some(name)) => format!("{prefix}/{name}"),
                    (_, None) => prefix.clone(),
                };
                match entry.kind() {
                    Some(git2::ObjectType::Tree) => tree_stack.push((entry.id(), child_path)),
                    Some(git2::ObjectType::Blob) => {
                        record_object(
                            &odb,
                            &mut seen,
                            &mut objects,
                            entry.id(),
                            2,
                            Some(child_path),
                        )?;
                    }
                    Some(git2::ObjectType::Commit) | None => {}
                    Some(git2::ObjectType::Tag | git2::ObjectType::Any) => {
                        record_object(
                            &odb,
                            &mut seen,
                            &mut objects,
                            entry.id(),
                            3,
                            Some(child_path),
                        )?;
                    }
                }
            }
        }
    }

    // Group by object kind and path hint so related objects stay in the same
    // pack for intra-pack delta compression while preserving deterministic order.
    objects.sort_by(|left, right| {
        left.kind_rank
            .cmp(&right.kind_rank)
            .then_with(|| left.name.as_deref().cmp(&right.name.as_deref()))
            .then_with(|| left.oid.as_bytes().cmp(right.oid.as_bytes()))
    });
    Ok(objects)
}

fn record_object(
    odb: &git2::Odb<'_>,
    seen: &mut HashSet<git2::Oid>,
    objects: &mut Vec<PackObject>,
    oid: git2::Oid,
    kind_rank: u8,
    name: Option<String>,
) -> Result<()> {
    if !seen.insert(oid) {
        return Ok(());
    }
    let (raw_size, _) = odb
        .read_header(oid)
        .with_context(|| format!("reading object header for {oid}"))?;
    objects.push(PackObject {
        oid,
        kind_rank,
        name,
        raw_size,
    });
    Ok(())
}

fn target_chunk_count(
    single: &BuiltPack,
    total_decoded_bytes: usize,
    total_objects: usize,
    limits: PackLimits,
) -> usize {
    // Target 75% of each limit to leave headroom for per-pack headers and
    // deltas that cannot cross chunk boundaries.
    let target_pack = (limits.max_pack_bytes.saturating_mul(3) / 4).max(1);
    let target_index = (limits.max_index_bytes.saturating_mul(3) / 4).max(1);
    let target_decoded = (limits.max_decoded_bytes.saturating_mul(3) / 4).max(1);
    let target_objects = limits.max_objects.max(1);

    let by_pack = usize::try_from(single.pack_bytes.div_ceil(target_pack)).unwrap_or(usize::MAX);
    let by_index = usize::try_from(single.idx_bytes.div_ceil(target_index)).unwrap_or(usize::MAX);
    let by_decoded = total_decoded_bytes.div_ceil(target_decoded);
    let by_objects = total_objects.div_ceil(target_objects);

    by_pack.max(by_index).max(by_decoded).max(by_objects).max(2)
}

fn partition_objects(
    objects: Vec<PackObject>,
    chunk_count: usize,
    max_objects: usize,
) -> Vec<Vec<PackObject>> {
    let total_weight: usize = objects.iter().fold(0usize, |acc, object| {
        acc.saturating_add(object.raw_size.max(1))
    });
    let target_weight = total_weight.div_ceil(chunk_count.max(1)).max(1);

    let mut chunks = Vec::with_capacity(chunk_count);
    let mut current = Vec::new();
    let mut current_weight = 0usize;

    for object in objects {
        let weight = object.raw_size.max(1);
        if !current.is_empty()
            && (current.len() >= max_objects
                || current_weight.saturating_add(weight) > target_weight)
        {
            chunks.push(current);
            current = Vec::new();
            current_weight = 0;
        }
        current_weight = current_weight.saturating_add(weight);
        current.push(object);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn split_chunk(mut chunk: Vec<PackObject>) -> (Vec<PackObject>, Vec<PackObject>) {
    let total_weight: usize = chunk.iter().fold(0usize, |acc, object| {
        acc.saturating_add(object.raw_size.max(1))
    });
    let midpoint = total_weight / 2;
    let mut accumulated = 0usize;
    let mut split_at = chunk.len() / 2;

    for (index, object) in chunk.iter().enumerate() {
        accumulated = accumulated.saturating_add(object.raw_size.max(1));
        if accumulated >= midpoint && index + 1 < chunk.len() {
            split_at = (index + 1).max(1);
            break;
        }
    }

    let split_at = split_at.clamp(1, chunk.len().saturating_sub(1));
    let right = chunk.split_off(split_at);
    (chunk, right)
}

/// Decompress a `.zst` file, stripping the `.zst` suffix.
///
/// # Errors
///
/// Returns an error if `path` has no filename, does not end in `.zst`, cannot
/// be decoded, or expands beyond `maximum_bytes`. The destination is replaced
/// only after decoding succeeds.
pub async fn zstd_decompress(
    path: &Path,
    dict: Option<&Path>,
    maximum_bytes: u64,
) -> Result<PathBuf> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        bail!("zstd path has no filename: {}", path.display());
    };
    let Some(stripped) = name.strip_suffix(".zst") else {
        bail!("zstd path does not end in .zst: {}", path.display());
    };
    let out = path.with_file_name(stripped);
    let input = path.to_path_buf();
    let dictionary = dict.map(Path::to_path_buf);
    let output = out.clone();
    tokio::task::spawn_blocking(move || {
        decompress_zstd_bounded(&input, dictionary.as_deref(), &output, maximum_bytes)
    })
    .await
    .context("zstd decompression task panicked")??;
    Ok(out)
}

fn decompress_zstd_bounded(
    input: &Path,
    dictionary: Option<&Path>,
    output: &Path,
    maximum_bytes: u64,
) -> Result<()> {
    let parent = output
        .parent()
        .context("zstd output path has no parent directory")?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".registry-decompress-")
        .tempfile_in(parent)
        .with_context(|| format!("creating temporary output in {}", parent.display()))?;
    let source = std::fs::File::open(input)
        .with_context(|| format!("opening compressed pack {}", input.display()))?;

    let dict_bytes = match dictionary {
        Some(dictionary) => Some(
            aos_fs::read_regular(
                dictionary,
                aos_fs::RegularReadOptions::follow(MAX_ZSTD_DICT_BYTES),
            )
            .with_context(|| format!("reading zstd dictionary {}", dictionary.display()))?,
        ),
        None => None,
    };
    aos_archive::decompress_zstd_with_dictionary(
        source,
        dict_bytes.as_deref(),
        &mut temporary,
        DecodeLimits::new(maximum_bytes),
    )
    .map_err(|error| match error {
        ArchiveError::ExceedsOutputLimit { limit } => {
            anyhow::anyhow!("decompressed pack exceeds {limit} byte limit")
        }
        other => anyhow::Error::new(other).context("decompressing zstd pack"),
    })?;

    temporary
        .as_file_mut()
        .sync_all()
        .context("syncing decompressed pack")?;
    temporary
        .persist(output)
        .map_err(|error| anyhow::anyhow!("installing decompressed pack: {error}"))?;
    Ok(())
}

/// Complete a thin pack with bases from `repo`.
///
/// libgit2's pack writer indexes the pack and resolves any thin deltas against
/// the repository's existing objects (the `git index-pack --fix-thin`
/// behavior).
///
/// # Errors
///
/// Returns an error if the pack cannot be read or indexed (e.g. a base object
/// is missing from `repo`).
pub async fn index_pack_fix_thin(repo: &Path, pack: &Path) -> Result<()> {
    index_pack(repo, pack).await
}

/// Index a pack into `repo`'s object store via libgit2's pack writer, which
/// regenerates and verifies the index (and resolves thin deltas against the
/// repository's objects, so it also completes thin packs).
///
/// # Errors
///
/// Returns an error if the pack cannot be read, is corrupt, or references base
/// objects absent from `repo`.
pub async fn index_pack(repo: &Path, pack: &Path) -> Result<()> {
    let repo = repo.to_path_buf();
    let pack = pack.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::io::{Read as _, Write as _};
        let repository = git2::Repository::open(&repo)
            .with_context(|| format!("opening git repository at {}", repo.display()))?;
        let odb = repository.odb().context("opening object database")?;
        let mut input =
            std::fs::File::open(&pack).with_context(|| format!("opening {}", pack.display()))?;
        let mut writer = odb.packwriter().context("creating pack writer")?;
        let mut buf = [0u8; 128 * 1024];
        loop {
            let n = input
                .read(&mut buf)
                .with_context(|| format!("reading {}", pack.display()))?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).context("writing pack data")?;
        }
        writer.commit().context("indexing pack")?;
        Ok(())
    })
    .await
    .context("index-pack task panicked")?
}

#[cfg(test)]
mod tests {
    use super::{
        PackLimits, collect_reachable_objects, full_packs, full_packs_blocking_with_limits,
        index_pack, zstd_decompress,
    };
    use crate::registry::repo;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeSet;
    use std::path::Path;

    /// Populates a bare SHA-256 repository with `blob_count` distinct
    /// high-entropy blobs so packs have realistic incompressible sizes.
    async fn init_sha256_fixture(repo_dir: &Path, blob_count: usize, blob_bytes: usize) -> String {
        repo::init_bare_sha256(repo_dir).await.unwrap();
        let repository = git2::Repository::open_bare(repo_dir).unwrap();
        let mut tree_builder = repository.treebuilder(None).unwrap();
        for index in 0..blob_count {
            let mut payload = Vec::with_capacity(blob_bytes);
            let mut counter = 0u64;
            while payload.len() < blob_bytes {
                let block = Sha256::digest(format!("blob-{index}-{counter}").as_bytes());
                let remaining = blob_bytes - payload.len();
                payload.extend_from_slice(&block[..remaining.min(block.len())]);
                counter += 1;
            }
            let blob_oid = repository.blob(&payload).unwrap();
            tree_builder
                .insert(format!("obj-{index:04}.bin"), blob_oid, 0o100644)
                .unwrap();
        }
        let tree_oid = tree_builder.write().unwrap();
        let tree = repository.find_tree(tree_oid).unwrap();
        let signature = git2::Signature::now("Test", "test@example.test").unwrap();
        let commit_oid = repository
            .commit(
                Some("refs/heads/master"),
                &signature,
                &signature,
                "release",
                &tree,
                &[],
            )
            .unwrap();
        commit_oid.to_string()
    }

    #[tokio::test]
    async fn full_packs_keeps_single_pack_when_within_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source.git");
        let out = tmp.path().join("packs");
        let commit = init_sha256_fixture(&source, 4, 256).await;

        let packs = full_packs(&source, &commit, &out).await.unwrap();

        assert_eq!(packs.len(), 1);
        let pack_path = &packs[0];
        let idx_path = pack_path.with_extension("idx");
        assert!(pack_path.exists());
        assert!(idx_path.exists());
        let idx_name = idx_path.file_name().unwrap().to_str().unwrap();
        let idx_bytes = std::fs::read(&idx_path).unwrap();
        aos_registry_format::pack_index::validate_against_pack(
            &format!("objects/pack/{idx_name}"),
            &idx_bytes,
            &std::fs::read(pack_path).unwrap(),
        )
        .unwrap();
        assert_eq!(sha256_idx_oids(&idx_bytes).len(), 6);
    }

    fn sha256_idx_oids(idx_bytes: &[u8]) -> Vec<String> {
        let count_offset = 8 + 255 * 4;
        let count = u32::from_be_bytes(
            idx_bytes[count_offset..count_offset + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        let oids_start = 8 + 256 * 4;
        (0..count)
            .map(|index| {
                let start = oids_start + index * 32;
                let mut hex_oid = String::with_capacity(64);
                for byte in &idx_bytes[start..start + 32] {
                    use std::fmt::Write as _;
                    write!(&mut hex_oid, "{byte:02x}").unwrap();
                }
                hex_oid
            })
            .collect()
    }

    #[tokio::test]
    async fn full_packs_splits_oversized_release_into_valid_self_contained_packs() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source.git");
        let out = tmp.path().join("packs");
        std::fs::create_dir_all(&out).unwrap();
        // 24 x 1024-byte incompressible blobs -> ~25 KiB single pack.
        let commit = init_sha256_fixture(&source, 24, 1024).await;

        let limits = PackLimits {
            max_pack_bytes: 10 * 1024,
            max_index_bytes: PackLimits::PUBLISHED.max_index_bytes,
            max_decoded_bytes: 12 * 1024,
            max_objects: PackLimits::PUBLISHED.max_objects,
            max_packs: PackLimits::PUBLISHED.max_packs,
        };
        let packs = full_packs_blocking_with_limits(&source, &commit, &out, limits).unwrap();

        assert!(
            packs.len() >= 3,
            "expected multi-pack split, got {}",
            packs.len()
        );

        let source_repo = git2::Repository::open_bare(&source).unwrap();
        let commit_oid = source_repo.revparse_single(&commit).unwrap().id();
        let expected_objects: std::collections::BTreeMap<String, usize> =
            collect_reachable_objects(&source_repo, commit_oid)
                .unwrap()
                .into_iter()
                .map(|object| (object.oid.to_string(), object.raw_size))
                .collect();
        let expected_oids: BTreeSet<String> = expected_objects.keys().cloned().collect();

        let mut indexed_oids = BTreeSet::new();
        let consumer = tmp.path().join("consumer.git");
        repo::init_bare_sha256(&consumer).await.unwrap();

        for pack_path in &packs {
            let idx_path = pack_path.with_extension("idx");
            let pack_bytes = std::fs::read(pack_path).unwrap();
            let idx_bytes = std::fs::read(&idx_path).unwrap();
            assert!(
                pack_bytes.len() as u64 <= limits.max_pack_bytes,
                "pack {} exceeded byte limit ({} > {})",
                pack_path.display(),
                pack_bytes.len(),
                limits.max_pack_bytes
            );
            let idx_name = idx_path.file_name().unwrap().to_str().unwrap();
            aos_registry_format::pack_index::validate_against_pack(
                &format!("objects/pack/{idx_name}"),
                &idx_bytes,
                &pack_bytes,
            )
            .unwrap();
            let pack_oids = sha256_idx_oids(&idx_bytes);
            let decoded: usize = pack_oids
                .iter()
                .map(|oid| *expected_objects.get(oid).unwrap())
                .sum();
            assert!(
                decoded <= limits.max_decoded_bytes,
                "pack {} exceeded decoded limit ({decoded} > {})",
                pack_path.display(),
                limits.max_decoded_bytes
            );
            for oid in pack_oids {
                assert!(
                    indexed_oids.insert(oid),
                    "duplicate object across split packs"
                );
            }
            index_pack(&consumer, pack_path).await.unwrap();
        }

        assert_eq!(indexed_oids, expected_oids);

        let consumer_repo = git2::Repository::open_bare(&consumer).unwrap();
        consumer_repo
            .reference("refs/tags/1.0.0", commit_oid, true, "test")
            .unwrap();
        let missing =
            repo::missing_objects_blocking(&consumer, &["refs/tags/1.0.0".to_string()]).unwrap();
        assert!(missing.is_empty(), "consumer missing objects: {missing:?}");
    }

    #[tokio::test]
    async fn full_packs_rejects_single_object_exceeding_pack_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source.git");
        let out = tmp.path().join("packs");
        std::fs::create_dir_all(&out).unwrap();
        let commit = init_sha256_fixture(&source, 1, 4096).await;

        let limits = PackLimits {
            max_pack_bytes: 1024,
            max_index_bytes: PackLimits::PUBLISHED.max_index_bytes,
            max_decoded_bytes: PackLimits::PUBLISHED.max_decoded_bytes,
            max_objects: PackLimits::PUBLISHED.max_objects,
            max_packs: PackLimits::PUBLISHED.max_packs,
        };
        let error = full_packs_blocking_with_limits(&source, &commit, &out, limits).unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot fit within publication pack limits"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn zstd_decompression_enforces_exact_output_limit() {
        let directory = tempfile::tempdir().unwrap();
        let compressed = directory.path().join("exact.pack.zst");
        let encoded = zstd::stream::encode_all(&b"abcd"[..], 1).unwrap();
        std::fs::write(&compressed, encoded).unwrap();

        let output = zstd_decompress(&compressed, None, 4).await.unwrap();

        assert_eq!(std::fs::read(output).unwrap(), b"abcd");
    }

    #[tokio::test]
    async fn zstd_decompression_removes_over_limit_output() {
        let directory = tempfile::tempdir().unwrap();
        let compressed = directory.path().join("oversized.pack.zst");
        let output = directory.path().join("oversized.pack");
        let encoded = zstd::stream::encode_all(&b"abcd"[..], 1).unwrap();
        std::fs::write(&compressed, encoded).unwrap();

        let error = zstd_decompress(&compressed, None, 3).await.unwrap_err();

        assert!(error.to_string().contains("3 byte limit"), "{error:#}");
        assert!(!output.exists());
    }
}
