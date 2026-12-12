//! Pure-Rust object fetcher for HTTP and file SHA-256 registry surfaces.
//!
//! libgit2 implements only the *smart* HTTP protocol and rejects a static
//! object tree (it requires the `application/x-git-upload-pack-advertisement`
//! content-type). AOS registries are served as a static *dumb*-HTTP layout —
//! `HEAD`, `info/refs`, and a complete set of loose objects under
//! `objects/<2>/<62>` (apr's `ensure_loose_completeness` guarantees every
//! reachable object has a loose copy). This module reads that layout through
//! the shared registry transport, including exported local file surfaces.
//!
//! # Wire format
//!
//! ```text
//! GET <base>/info/refs        ->  "<oid>\t<refname>\n" lines (peeled "^{}"
//!                                 lines for annotated tags are ignored)
//! GET <base>/HEAD             ->  "ref: refs/heads/<branch>\n"  (or a bare oid)
//! GET <base>/objects/info/packs -> "P pack-<hash>.pack\n" lines
//! GET <base>/objects/pack/pack-<hash>.pack -> raw packfile
//! GET <base>/objects/<oid[0:2]>/<oid[2:]>  -> a zlib-compressed loose object:
//!                                 inflate -> "<type> <size>\0<body>"
//! ```
//!
//! # Algorithm
//!
//! Refs are resolved to OIDs via `info/refs`/`HEAD`. Then, in two phases:
//!
//! 1. **Packs (fast path).** Every pack listed in `objects/info/packs` is
//!    downloaded concurrently and indexed with libgit2's pack writer
//!    (equivalent to `git index-pack`, which regenerates and verifies the
//!    `.idx`). A registry's whole reachable graph is usually one or a few
//!    packs, so this replaces thousands of per-object round trips.
//! 2. **Loose (correctness fallback).** The graph reachable from the targets
//!    is walked through the local object store (see
//!    `repo::missing_objects_blocking`); objects absent from packs or
//!    reconstructed under the wrong SHA-256 identity are fetched loose,
//!    individually verified, and the walk repeats to a fixpoint. A registry's
//!    dumb-HTTP layout guarantees loose completeness, so this always
//!    terminates with the full valid graph local.
//!
//! Finally the destination refs are set. Object *content* integrity is enforced
//! here (loose objects by hash, packed objects by the indexer's content
//! addressing); *commit* trust (signatures, fast-forward) is enforced by the
//! caller after the fetch, exactly as for the smart transports.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
#[cfg(test)]
use aos_transfer::progress::TransferObserver;
use aos_transfer::progress::TransferProgress;
use futures_util::stream::{self, StreamExt};
use sha2::{Digest, Sha256};

use crate::registry::repo;
use crate::registry::transport::RegistryTransport;
use crate::registry::transport::join_cache_url;

/// Upper bound on objects fetched in a single sync, a backstop against a
/// malicious or broken origin advertising an unbounded graph. Real registries
/// are far smaller; the visited set already prevents cycles.
const MAX_OBJECTS: usize = 2_000_000;
const MAX_PACKS: usize = 64;
const MAX_PACK_BYTES: u64 = 512 * 1024 * 1024;
const MAX_LOOSE_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOOSE_INFLATED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SYNC_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum object downloads in flight at once. Dumb-HTTP is latency-bound (one
/// GET per object), so the graph walk fetches each breadth-first level
/// concurrently; this caps the fan-out to stay friendly to static origins
/// (S3/garage/nginx) while still hiding round-trip latency.
const MAX_CONCURRENCY: usize = 24;

struct SyncBudget {
    used: AtomicU64,
    maximum: u64,
}

impl SyncBudget {
    fn new(maximum: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            maximum,
        }
    }

    fn charge(&self, bytes: u64) -> Result<()> {
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.maximum)
            })
            .map_err(|_| anyhow::anyhow!("registry sync exceeded {} byte limit", self.maximum))?;
        Ok(())
    }
}

/// Fetch `refspecs` from a dumb-HTTP(S) registry at `base_url` into the bare
/// repository at `repo_dir`.
///
/// `refspecs` use git's `src:dst` form (a leading `+` for force is accepted and
/// ignored — refs are always overwritten). A `src` with no `:dst` fetches the
/// objects without creating a local ref (used for commit-pinned tracking). A
/// trailing `/*` wildcard expands over matching advertised refs.
///
/// # Errors
///
/// Returns an error if the origin is unreachable, advertises a malformed
/// `info/refs`, serves an object whose content does not match its OID, or a
/// requested ref cannot be resolved.
pub async fn fetch(repo_dir: &Path, base_url: &str, refspecs: &[String]) -> Result<()> {
    fetch_with_progress(repo_dir, base_url, refspecs, None).await
}

/// Fetches a static registry while reporting aggregate received bytes.
///
/// # Errors
///
/// Returns an error under the same transport, validation, and ref-resolution
/// conditions as [`fetch`].
pub async fn fetch_with_progress(
    repo_dir: &Path,
    base_url: &str,
    refspecs: &[String],
    progress: Option<&TransferProgress>,
) -> Result<()> {
    let mut verified = repo::VerifiedObjectGraph::new(repo_dir);
    fetch_with_verified_graph(repo_dir, base_url, refspecs, progress, &mut verified).await
}

/// Fetches refs while reusing complete graphs verified during this update.
///
/// # Errors
///
/// Returns the same errors as [`fetch_with_progress`].
pub async fn fetch_with_verified_graph(
    repo_dir: &Path,
    base_url: &str,
    refspecs: &[String],
    progress: Option<&TransferProgress>,
    verified: &mut repo::VerifiedObjectGraph,
) -> Result<()> {
    let client = aos_transfer::http_client::default_client()?;
    fetch_with_optional_head(
        repo_dir, base_url, refspecs, progress, verified, &client, false,
    )
    .await
    .map(|_| ())
}

/// Fetches selected references and an optional roster HEAD using one advertisement.
///
/// # Errors
/// Returns an error if required refs, downloads, or object verification fail.
pub async fn fetch_with_optional_head(
    repo_dir: &Path,
    base_url: &str,
    refspecs: &[String],
    progress: Option<&TransferProgress>,
    verified: &mut repo::VerifiedObjectGraph,
    client: &reqwest::Client,
    include_head: bool,
) -> Result<bool> {
    let engine = std::sync::Arc::new(aos_transfer::TransferEngine::with_http_client(
        aos_transfer::TransferEngineConfig::default(),
        client.clone(),
    ));
    let reader = RegistryTransport::new(base_url)?.with_engine(engine);
    let budget = SyncBudget::new(MAX_SYNC_BYTES);

    set_phase(progress, "Reading registry references");
    let advertised = fetch_info_refs(&reader, base_url, progress, &budget).await?;
    let head = fetch_head_oid(&reader, &advertised, progress, &budget).await?;

    // Resolve every refspec to (oid, optional destination ref).
    let mut targets: Vec<(String, Option<String>)> = Vec::new();
    for spec in refspecs {
        resolve_refspec(spec, &advertised, head.as_deref(), &mut targets)?;
    }

    let fetched_head = include_head && head.is_some();
    if let Some(head) = head.filter(|_| include_head) {
        targets.push((head, Some("refs/remotes/origin/HEAD".to_owned())));
    }

    let target_oids: Vec<String> = targets.iter().map(|(oid, _)| oid.clone()).collect();
    let objects_dir = repo::objects_dir(repo_dir)?;

    // Walk the local graph first: a repeat sync with no upstream change finds
    // nothing missing and downloads no objects at all — only the refs (below)
    // may need re-pointing.
    if let Some(progress) = progress {
        progress.activity_phase("Verifying registry objects");
    }
    let mut missing = verified.missing_objects(&target_oids).await?;

    if !missing.is_empty() {
        // Pack phase (fast path): download + index advertised packs we do not
        // already have. A handful of large requests instead of one round trip
        // per loose object; libgit2's indexer verifies each pack on commit.
        set_phase(progress, "Discovering registry packs");
        let advertised = fetch_pack_list(&reader, base_url, progress, &budget).await?;
        let pack_dir = objects_dir.join("pack");
        let new_packs: Vec<String> = advertised
            .into_iter()
            .filter(|name| !pack_dir.join(name).exists())
            .collect();
        if !new_packs.is_empty() {
            set_phase(progress, "Downloading registry packs");
            // The pack phase is a fast-path optimization. libgit2's streaming
            // indexer can intermittently reject an otherwise-complete pack with a
            // generic write error; rather than failing the whole sync, fall
            // through to the loose phase below, which fetches and individually
            // hash-verifies every still-missing object (the dumb-HTTP layout
            // guarantees loose completeness). On success, prune what the pack
            // already covered so the loose phase only fetches the remainder.
            if let Some(progress) = progress {
                progress.activity_phase("Indexing registry packs");
            }
            // A new pack can change how even existing OIDs are reconstructed.
            verified.invalidate();
            let mut any_pack_indexed = false;
            for name in new_packs {
                let pack = fetch_pack(&reader, base_url, &name, progress, &budget).await?;
                let repo_path = repo_dir.to_path_buf();
                let indexed = tokio::task::spawn_blocking(move || {
                    repo::index_packs_blocking(&repo_path, std::slice::from_ref(&pack))
                })
                .await
                .context("pack-indexing task panicked")?;
                if indexed.is_err() {
                    break;
                }
                any_pack_indexed = true;
            }
            if any_pack_indexed {
                missing = verified.missing_objects(&target_oids).await?;
            }
        }

        // Loose fallback: fetch whatever the packs did not cover (a registry's
        // dumb-HTTP layout guarantees loose completeness). Each round downloads
        // the current missing frontier concurrently; reading a fetched object
        // can reveal deeper references, so it iterates to a fixpoint.
        let mut total_fetched = 0usize;
        while !missing.is_empty() {
            set_phase(
                progress,
                &format!("Downloading registry objects ({})", missing.len()),
            );
            total_fetched += missing.len();
            if total_fetched > MAX_OBJECTS {
                bail!("registry object graph exceeded {MAX_OBJECTS} objects; refusing to continue");
            }
            let objects_dir = &objects_dir;
            let reader = &reader;
            let budget = &budget;
            verified.invalidate();
            stream::iter(missing)
                .map(|oid| async move {
                    fetch_loose(reader, base_url, objects_dir, &oid, progress, budget).await
                })
                .buffer_unordered(MAX_CONCURRENCY)
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .collect::<Result<Vec<_>>>()?;
            if let Some(progress) = progress {
                progress.activity_phase("Verifying registry objects");
            }
            missing = verified.missing_objects(&target_oids).await?;
        }
    }

    // Point destination refs at the resolved OIDs.
    let mut ref_writes: Vec<(String, String)> = Vec::new();
    for (oid, dst) in targets {
        if let Some(dst) = dst {
            ref_writes.push((dst, oid));
        }
    }
    if !ref_writes.is_empty() {
        if let Some(progress) = progress {
            progress.activity_phase("Updating registry references");
        }
        let repo_dir = repo_dir.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<()> {
            for (refname, oid) in ref_writes {
                repo::set_reference(&repo_dir, &refname, &oid)?;
            }
            Ok(())
        })
        .await
        .context("ref-writing task panicked")??;
    }

    Ok(fetched_head)
}

/// Reads a static object through the shared transport and records its bytes.
async fn read_object(
    reader: &RegistryTransport,
    relative: &str,
    maximum_bytes: u64,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<(reqwest::StatusCode, Vec<u8>)> {
    let Some(body) = reader.read_optional(relative, maximum_bytes).await? else {
        return Ok((reqwest::StatusCode::NOT_FOUND, Vec::new()));
    };
    if let Some(progress) = progress {
        progress.inc(body.len() as u64);
    }
    budget.charge(body.len() as u64)?;
    Ok((reqwest::StatusCode::OK, body))
}

/// Download one missing object and install it as a loose file.
///
/// Downloads the compressed object, verifies its SHA-256 matches `oid` (the
/// inflated bytes are git's `"<type> <size>\0<body>"` pre-image), and writes it
/// verbatim under `objects/<2>/<62>`.
async fn fetch_loose(
    reader: &RegistryTransport,
    base_url: &str,
    objects_dir: &Path,
    oid: &str,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<()> {
    let loose_path = loose_object_path(objects_dir, oid)?;
    let compressed = fetch_object(reader, base_url, oid, progress, budget).await?;
    let inflated = inflate(&compressed, MAX_LOOSE_INFLATED_BYTES)
        .with_context(|| format!("inflating object {oid}"))?;
    verify_oid(oid, &inflated)?;
    write_loose_verbatim(&loose_path, &compressed).await
}

/// Fetch the list of packfile names from `objects/info/packs`.
///
/// The file holds `P pack-<hash>.pack` lines. A missing file (404) means the
/// origin serves no packs (loose-only), returning an empty list.
async fn fetch_pack_list(
    reader: &RegistryTransport,
    base_url: &str,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<Vec<String>> {
    let url = join_cache_url(base_url, "objects/info/packs");
    let (status, body) = read_object(
        reader,
        "objects/info/packs",
        8 * 1024 * 1024,
        progress,
        budget,
    )
    .await?;
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !status.is_success() {
        bail!("fetching {url} failed with {status}");
    }
    parse_pack_list(&body)
}

fn parse_pack_list(body: &[u8]) -> Result<Vec<String>> {
    let body = String::from_utf8_lossy(body);
    let mut names = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        // Lines are "P <pack-name>.pack"; ignore blanks and other markers.
        if let Some(name) = line.strip_prefix("P ") {
            let name = name.trim();
            if name.ends_with(".pack") && is_safe_pack_name(name) {
                if names.len() >= MAX_PACKS {
                    bail!("registry advertises more than {MAX_PACKS} packs");
                }
                names.push(name.to_string());
            } else {
                bail!("malformed pack name in objects/info/packs: {name:?}");
            }
        }
    }
    Ok(names)
}

/// Download one packfile's raw bytes from `objects/pack/<name>`.
///
/// Only the `.pack` is fetched; libgit2's indexer regenerates and verifies the
/// `.idx`, so a server-supplied index is never trusted.
async fn fetch_pack(
    reader: &RegistryTransport,
    base_url: &str,
    name: &str,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<Vec<u8>> {
    let url = join_cache_url(base_url, &format!("objects/pack/{name}"));
    let (status, body) = read_object(
        reader,
        &format!("objects/pack/{name}"),
        MAX_PACK_BYTES,
        progress,
        budget,
    )
    .await?;
    if !status.is_success() {
        bail!("fetching pack {url} failed with {status}");
    }
    Ok(body)
}

/// `true` for a `pack-<hex>.pack` name with no path-traversal characters.
fn is_safe_pack_name(name: &str) -> bool {
    name.starts_with("pack-")
        && !name.contains('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Fetch and parse `info/refs` into a `refname -> oid` map.
///
/// Peeled `^{}` lines (annotated-tag commit targets) are skipped; the tag
/// object itself is walked.
async fn fetch_info_refs(
    reader: &RegistryTransport,
    base_url: &str,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<HashMap<String, String>> {
    let url = join_cache_url(base_url, "info/refs");
    let (status, body) =
        read_object(reader, "info/refs", 32 * 1024 * 1024, progress, budget).await?;
    if !status.is_success() {
        bail!("fetching {url} failed with {status}");
    }
    let body = String::from_utf8_lossy(&body);

    let mut map = HashMap::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (oid, name) = line
            .split_once('\t')
            .with_context(|| format!("malformed info/refs line: {line:?}"))?;
        if name.ends_with("^{}") {
            continue;
        }
        validate_oid(oid)?;
        map.insert(name.to_string(), oid.to_string());
    }
    Ok(map)
}

/// Resolve the origin `HEAD` to an OID via the `HEAD` file's symref (or a bare
/// OID). Returns `None` if `HEAD` is absent or unresolvable.
async fn fetch_head_oid(
    reader: &RegistryTransport,
    advertised: &HashMap<String, String>,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<Option<String>> {
    let (status, body) = read_object(reader, "HEAD", 4096, progress, budget).await?;
    if !status.is_success() {
        return Ok(None);
    }
    let body = String::from_utf8_lossy(&body);
    let body = body.trim();
    if let Some(refname) = body.strip_prefix("ref: ") {
        return Ok(advertised.get(refname.trim()).cloned());
    }
    if validate_oid(body).is_ok() {
        return Ok(Some(body.to_string()));
    }
    Ok(None)
}

/// Expand one refspec into `(oid, optional dst-ref)` targets.
fn resolve_refspec(
    spec: &str,
    advertised: &HashMap<String, String>,
    head: Option<&str>,
    out: &mut Vec<(String, Option<String>)>,
) -> Result<()> {
    let spec = spec.strip_prefix('+').unwrap_or(spec);
    let (src, dst) = match spec.split_once(':') {
        Some((src, dst)) => (src, Some(dst)),
        None => (spec, None),
    };

    // Wildcard refspec, e.g. refs/tags/*:refs/tags/*.
    if let (Some(src_prefix), Some(dst)) = (src.strip_suffix('*'), dst) {
        let dst_prefix = dst
            .strip_suffix('*')
            .context("wildcard source needs a wildcard destination")?;
        for (name, oid) in advertised {
            if let Some(rest) = name.strip_prefix(src_prefix) {
                out.push((oid.clone(), Some(format!("{dst_prefix}{rest}"))));
            }
        }
        return Ok(());
    }

    let oid = if src == "HEAD" {
        head.context("origin advertises no resolvable HEAD")?
            .to_string()
    } else if validate_oid(src).is_ok() {
        src.to_string()
    } else if let Some(oid) = advertised.get(src) {
        oid.clone()
    } else {
        bail!("registry origin does not advertise ref {src}");
    };
    out.push((oid, dst.map(str::to_string)));
    Ok(())
}

/// Download a single loose object (zlib-compressed bytes).
async fn fetch_object(
    reader: &RegistryTransport,
    base_url: &str,
    oid: &str,
    progress: Option<&TransferProgress>,
    budget: &SyncBudget,
) -> Result<Vec<u8>> {
    let path = format!("objects/{}/{}", &oid[..2], &oid[2..]);
    let url = join_cache_url(base_url, &path);
    let (status, body) =
        read_object(reader, &path, MAX_LOOSE_COMPRESSED_BYTES, progress, budget).await?;
    if !status.is_success() {
        bail!("fetching object {url} failed with {status}");
    }
    Ok(body)
}

fn set_phase(progress: Option<&TransferProgress>, phase: &str) {
    if let Some(progress) = progress {
        progress.phase(phase);
    }
}

/// Inflate a zlib-compressed loose object into `"<type> <size>\0<body>"`.
fn inflate(compressed: &[u8], maximum_bytes: u64) -> Result<Vec<u8>> {
    let mut decoder = flate2::read::ZlibDecoder::new(compressed);
    let mut out = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = decoder
            .read(&mut buffer)
            .context("zlib decompression failed")?;
        if read == 0 {
            break;
        }
        let next = (out.len() as u64)
            .checked_add(read as u64)
            .context("inflated object size overflow")?;
        if next > maximum_bytes {
            bail!("inflated object exceeds {maximum_bytes} byte limit");
        }
        out.try_reserve(read)
            .context("reserving inflated object storage")?;
        out.extend_from_slice(&buffer[..read]);
    }
    Ok(out)
}

/// Verify that the inflated object hashes to `oid` under git's SHA-256 object
/// id (the inflated bytes already are git's `"<type> <size>\0<body>"`
/// pre-image).
fn verify_oid(oid: &str, inflated: &[u8]) -> Result<()> {
    let mut hasher = Sha256::new();
    hasher.update(inflated);
    let computed = hex::encode(hasher.finalize());
    if computed != oid {
        bail!("object {oid} content hash mismatch (got {computed}); registry may be corrupt");
    }
    Ok(())
}

/// Write the compressed object verbatim to its loose path, creating the fanout
/// directory. Writes are atomic via a uniquely named sibling temp file, fsync,
/// and rename so concurrent writers never collide and readers never observe a
/// partial object.
async fn write_loose_verbatim(loose_path: &Path, compressed: &[u8]) -> Result<()> {
    let dest = loose_path.to_path_buf();
    let payload = compressed.to_vec();
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(
            &dest,
            &payload,
            aos_fs::AtomicWriteOptions::new()
                .mode(0o644)
                .create_parents(true),
        )
        .with_context(|| format!("installing {}", dest.display()))
    })
    .await
    .context("joining loose object write task")?
}

/// The loose path `objects/<oid[0:2]>/<oid[2:]>` for `oid`.
fn loose_object_path(objects_dir: &Path, oid: &str) -> Result<std::path::PathBuf> {
    validate_oid(oid)?;
    Ok(objects_dir.join(&oid[..2]).join(&oid[2..]))
}

/// Validate that `oid` is a 64-character lowercase SHA-256 hex string.
fn validate_oid(oid: &str) -> Result<()> {
    if aos_core::digest::is_lower_hex_len(oid, 64) {
        Ok(())
    } else {
        bail!("not a valid sha256 object id: {oid:?}");
    }
}

#[cfg(test)]
mod tests;
