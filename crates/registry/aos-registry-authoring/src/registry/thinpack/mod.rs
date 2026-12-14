//! Pure-Rust thin packfile generation for delta release transfer.
//!
//! libgit2's `PackBuilder` only emits self-contained packs, so it cannot
//! replace `git pack-objects --thin` (delta-encode the objects new in a release
//! against objects from a *previous* release that are not in the pack). This
//! module writes such a thin pack directly.
//!
//! # What it produces
//!
//! A SHA-256 packfile containing exactly the objects reachable from `to` but
//! not from `from`. Several construction strategies are tried (store-whole,
//! same-path delta, windowed delta) and the one with the smallest *zstd-wrapped*
//! size — the artifact actually transferred — is kept, so the choice can never
//! be worse than any single strategy. New blobs chosen for delta are stored as
//! `OBJ_REF_DELTA` (a 32-byte base OID + a copy/insert delta). The consumer
//! completes the pack with libgit2's pack-writer (`git index-pack --fix-thin`
//! semantics), which resolves the external bases from its own object store —
//! verified to work for SHA-256.
//!
//! # Pack wire format (SHA-256)
//!
//! ```text
//! "PACK" | u32 version=2 (BE) | u32 object-count (BE)
//! per object:
//!   varint type+size header  (type: 1=commit 2=tree 3=blob 4=tag 7=ref-delta)
//!   ref-delta only: 32-byte base OID
//!   zlib(object body | delta data)
//! trailer: 32-byte SHA-256 of all preceding bytes
//! ```

mod base_pool;
mod delta;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use base_pool::{BasePool, build_base_pool, object_paths, reachable_from};
use delta::{SUFFIX_ARRAY_MAX_BASE, build_suffix_array, encode_delta};

/// zstd level used to *rank* candidate packs. Lower than the production level
/// for speed; the ordering between candidates is stable across levels.
const PROBE_LEVEL: i32 = 19;

/// zstd long-distance window log used for both ranking and production
/// ([`aos_registry_client::registry::pack::ZSTD_LONG`]); the 128 MiB window is what lets zstd
/// dedup across pack objects, so it must be on when ranking.
const PROBE_WINDOW_LOG: u32 = 27;

/// git object type codes used in pack object headers.
const OBJ_COMMIT: u8 = 1;
const OBJ_TREE: u8 = 2;
const OBJ_BLOB: u8 = 3;
const OBJ_TAG: u8 = 4;
const OBJ_REF_DELTA: u8 = 7;

/// A pack-construction strategy. Each produces a complete, valid thin pack;
/// [`write_thin_pack`] builds one pack per strategy and keeps whichever has the
/// smallest zstd-wrapped size, so adding a strategy can only help.
#[derive(Clone, Copy, Debug)]
enum Strategy {
    /// Store every object whole and let the zstd-long wrapper dedup across
    /// them — best when new blobs resemble each other more than `from`.
    Whole,
    /// Delta each blob against the same-path blob in `from` — best for
    /// in-place edits, whose prior version (external to the pack) is the ideal
    /// base and which zstd cannot otherwise reach.
    SamePath,
    /// Delta each blob against the best of a window of candidate bases in
    /// `from` (same path, same basename, nearest size) — catches renames and
    /// new-but-similar files.
    Windowed,
}

/// Strategies tried for every release; the smallest zstd-wrapped result wins.
const STRATEGIES: [Strategy; 3] = [Strategy::Whole, Strategy::SamePath, Strategy::Windowed];

/// One object to pack, read into memory with its tip-tree path for base
/// selection.
struct Input {
    kind: git2::ObjectType,
    data: Vec<u8>,
    path: Option<String>,
}

/// Write a thin pack of the objects in `to` but not in `from` to `out_path`.
///
/// Equivalent to `git pack-objects --thin` over `to ^from`. Builds one
/// candidate pack per [`Strategy`] and writes whichever has the smallest
/// zstd-wrapped size — the artifact actually transferred — so the choice can
/// never be worse than any single strategy. Objects are read single-threaded
/// (libgit2's odb is not `Send`); the per-strategy delta search runs in
/// parallel with rayon.
///
/// # Errors
///
/// Returns an error if the repository cannot be opened, the commits cannot be
/// resolved, an object cannot be read, or the pack cannot be written.
pub fn write_thin_pack(
    repo_dir: &Path,
    from_commit: &str,
    to_commit: &str,
    out_path: &Path,
) -> Result<()> {
    let repo = git2::Repository::open(repo_dir)
        .with_context(|| format!("opening git repository at {}", repo_dir.display()))?;
    let from = repo
        .revparse_single(from_commit)
        .with_context(|| format!("resolving {from_commit}"))?
        .peel_to_commit()
        .with_context(|| format!("{from_commit} is not a commit"))?
        .id();
    let to = repo
        .revparse_single(to_commit)
        .with_context(|| format!("resolving {to_commit}"))?
        .peel_to_commit()
        .with_context(|| format!("{to_commit} is not a commit"))?
        .id();

    let from_objects = reachable_from(&repo, from)?;
    let to_objects = reachable_from(&repo, to)?;
    let pool = build_base_pool(&repo, from)?;
    let to_path_by_object = object_paths(&repo, to)?;
    let odb = repo.odb().context("opening object database")?;

    // Read phase (single-thread): load each to-pack object, and gather every
    // base any strategy might use (the windowed window is a superset).
    let mut inputs: Vec<Input> = Vec::new();
    let mut needed_bases: HashSet<git2::Oid> = HashSet::new();
    for oid in to_objects.difference(&from_objects) {
        let object = odb
            .read(*oid)
            .with_context(|| format!("reading object {oid}"))?;
        let kind = object.kind();
        let data = object.data().to_vec();
        let path = if matches!(kind, git2::ObjectType::Blob | git2::ObjectType::Tree) {
            to_path_by_object.get(oid).cloned()
        } else {
            None
        };
        if let Some(path) = &path {
            for base in pool.select(path, data.len()) {
                needed_bases.insert(base);
            }
        }
        inputs.push(Input { kind, data, path });
    }
    let mut base_data: HashMap<git2::Oid, Vec<u8>> = HashMap::with_capacity(needed_bases.len());
    for base in needed_bases {
        if let Ok(object) = odb.read(base) {
            base_data.insert(base, object.data().to_vec());
        }
    }

    // Precompute a suffix array per base (in parallel, once) so the delta
    // search finds optimal longest matches without rebuilding the index per
    // blob. Oversized bases are skipped (they fall back to the hash matcher).
    let base_index: HashMap<git2::Oid, Vec<u32>> = base_data
        .par_iter()
        .filter(|(_, data)| !data.is_empty() && data.len() <= SUFFIX_ARRAY_MAX_BASE)
        .map(|(oid, data)| (*oid, build_suffix_array(data)))
        .collect();

    // Build a candidate pack per strategy, then keep the one whose zstd-wrapped
    // size is smallest (the production transport artifact).
    let mut best: Option<Vec<u8>> = None;
    let mut best_len = usize::MAX;
    for strategy in STRATEGIES {
        let pack = build_pack(&inputs, strategy, &pool, &base_data, &base_index)?;
        let zlen = zstd_probe_len(&pack)
            .with_context(|| format!("ranking {strategy:?} pack candidate"))?;
        if zlen < best_len {
            best_len = zlen;
            best = Some(pack);
        }
    }
    let pack = best.context("no pack strategy produced output")?;

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    aos_fs::write_atomic(
        out_path,
        &pack,
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("writing {}", out_path.display()))?;
    Ok(())
}

/// Build one candidate pack under `strategy`, delta-searching objects in
/// parallel.
fn build_pack(
    inputs: &[Input],
    strategy: Strategy,
    pool: &BasePool,
    base_data: &HashMap<git2::Oid, Vec<u8>>,
    base_index: &HashMap<git2::Oid, Vec<u32>>,
) -> Result<Vec<u8>> {
    let entries = inputs
        .par_iter()
        .map(|input| encode_input(input, strategy, pool, base_data, base_index))
        .collect::<Result<Vec<_>>>()?;
    Ok(assemble_pack(&entries))
}

/// Encode one object under `strategy`: pick the smallest delta over the
/// strategy's candidate bases (when it beats storing the blob), else store the
/// object whole.
fn encode_input(
    input: &Input,
    strategy: Strategy,
    pool: &BasePool,
    base_data: &HashMap<git2::Oid, Vec<u8>>,
    base_index: &HashMap<git2::Oid, Vec<u32>>,
) -> Result<Vec<u8>> {
    if matches!(input.kind, git2::ObjectType::Blob | git2::ObjectType::Tree)
        && let Some(path) = &input.path
    {
        let bases = match strategy {
            Strategy::Whole => Vec::new(),
            Strategy::SamePath => pool.same_path(path).into_iter().collect(),
            Strategy::Windowed => pool.select(path, input.data.len()),
        };
        let mut best: Option<(git2::Oid, Vec<u8>)> = None;
        for (index, base_oid) in bases.iter().enumerate() {
            let Some(base) = base_data.get(base_oid) else {
                continue;
            };
            let delta = encode_delta(
                base,
                &input.data,
                base_index.get(base_oid).map(Vec::as_slice),
            );
            if best.as_ref().is_none_or(|(_, b)| delta.len() < b.len()) {
                best = Some((*base_oid, delta));
            }
            // The same-path base (index 0) is usually optimal; stop early if it
            // already halves the blob.
            if index == 0
                && let Some((_, b)) = &best
                && b.len() * 2 < input.data.len()
            {
                break;
            }
        }
        if let Some((base_oid, delta)) = best
            && delta.len() < input.data.len()
        {
            return encode_entry(OBJ_REF_DELTA, &delta, Some(base_oid));
        }
    }
    encode_entry(type_code(input.kind)?, &input.data, None)
}

/// Compress `data` with the production zstd parameters and return its size,
/// for ranking candidate packs by their transport size.
fn zstd_probe_len(data: &[u8]) -> Result<usize> {
    let mut encoder =
        zstd::stream::write::Encoder::new(Vec::new(), PROBE_LEVEL).context("zstd encoder")?;
    encoder
        .long_distance_matching(true)
        .context("enabling zstd long-distance matching")?;
    encoder
        .window_log(PROBE_WINDOW_LOG)
        .context("setting zstd window log")?;
    encoder.write_all(data).context("zstd probe write")?;
    Ok(encoder.finish().context("zstd probe finish")?.len())
}

/// Map a git2 object kind to its pack type code.
fn type_code(kind: git2::ObjectType) -> Result<u8> {
    Ok(match kind {
        git2::ObjectType::Commit => OBJ_COMMIT,
        git2::ObjectType::Tree => OBJ_TREE,
        git2::ObjectType::Blob => OBJ_BLOB,
        git2::ObjectType::Tag => OBJ_TAG,
        other => bail!("cannot pack object of type {other:?}"),
    })
}

/// Encode one pack entry: the type+size header, an optional 32-byte ref-delta
/// base OID, and the deflated body.
///
/// The body is deflated at level 0 (a valid zlib stream of stored blocks,
/// equivalent to `git pack-objects --compression=0`). The pack is not the final
/// transfer artifact — it is wrapped with `zstd --long` ([`crate::registry::pack::zstd_compress`]),
/// whose 128 MiB window compresses across objects far better than per-object
/// zlib could, so we leave the bytes uncompressed here and let zstd do the work.
fn encode_entry(obj_type: u8, body: &[u8], base: Option<git2::Oid>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_obj_header(&mut out, obj_type, body.len());
    if let Some(base) = base {
        out.extend_from_slice(base.as_bytes());
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
    encoder.write_all(body).context("deflating pack entry")?;
    out.extend_from_slice(&encoder.finish().context("finishing zlib stream")?);
    Ok(out)
}

/// Assemble the full packfile from encoded entries, appending the SHA-256
/// trailer.
fn assemble_pack(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut pack = Vec::new();
    pack.extend_from_slice(b"PACK");
    pack.extend_from_slice(&2u32.to_be_bytes());
    pack.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for entry in entries {
        pack.extend_from_slice(entry);
    }
    let digest = Sha256::digest(&pack);
    pack.extend_from_slice(&digest);
    pack
}

/// Write a pack object header: type in bits 4-6 of the first byte, size as a
/// little-endian base-128 varint (4 low bits in the first byte, then 7 bits
/// per continuation byte).
pub(super) fn write_obj_header(out: &mut Vec<u8>, obj_type: u8, size: usize) {
    let mut size = size;
    let mut byte = (obj_type << 4) | ((size & 0x0f) as u8);
    size >>= 4;
    while size > 0 {
        out.push(byte | 0x80);
        byte = (size & 0x7f) as u8;
        size >>= 7;
    }
    out.push(byte);
}
