//! Predecessor-verified NAR seed reuse for static Nix binary-cache generation.
//!
//! Supports two read-only seed layouts without trusting unverified bytes:
//!
//! 1. **Static Nix binary cache** (`<seed>/<hash>.narinfo` + `<seed>/nar/<name>`).
//! 2. **Finalized release bundle** (`<seed>/release-manifest.json`,
//!    `<seed>/cache/narinfo/<hash>.narinfo`, and bundle-relative NAR payloads
//!    indexed via `authenticated-by -> narinfo/<hash>`).
//!
//! Every candidate seed entry is checked against the live `/nix/store`
//! `(store_path, nar_hash, nar_size, references)` and desired compression. The
//! seed NAR file is opened with `O_NOFOLLOW`, verified in a single streaming
//! pass for both compressed `(FileHash, FileSize)` and decompressed
//! `(NarHash, NarSize)`, and either hard-linked (when already read-only) or
//! copied into the target cache. Any missing, symlinked, mismatched, or
//! corrupted candidate returns `None` so the caller falls back to dumping and
//! compressing directly from `/nix/store`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_nar::cache::{NarCompression, canonical_sha256_hex, nar_url};
use aos_nar::info::store_hash;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::super::{CachePathInfo, MAX_NARINFO_BYTES};

/// Upper bound on reading a predecessor bundle's `release-manifest.json`.
const MAX_SEED_MANIFEST_BYTES: usize = 256 * 1024 * 1024;

/// Streaming buffer size for single-pass seed NAR verification and copy.
const VERIFY_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct SeedManifestEnvelope {
    payload: SeedManifestPayload,
}

#[derive(Debug, Deserialize)]
struct SeedManifestPayload {
    artifacts: Vec<SeedManifestArtifact>,
}

#[derive(Debug, Deserialize)]
struct SeedManifestArtifact {
    path: String,
    #[serde(default)]
    relationships: Vec<SeedManifestRelationship>,
}

#[derive(Debug, Deserialize)]
struct SeedManifestRelationship {
    relation: String,
    target: String,
}

enum SeedLayout {
    /// Standard static cache: `<root>/<hash>.narinfo` and `<root>/nar/<name>`.
    StaticCache,
    /// Finalized release bundle: `<root>/cache/narinfo/<hash>.narinfo` and
    /// manifest-indexed NAR paths under `packages/`, `sources/`, `closure/`.
    ReleaseBundle {
        nar_paths_by_hash: BTreeMap<String, PathBuf>,
    },
}

/// Verified predecessor cache or release bundle supplying candidate NAR files.
pub(in crate::registry::nixcache) struct SeedCache {
    root: PathBuf,
    layout: SeedLayout,
}

/// One seed NAR that passed full compressed and decompressed identity checks
/// and has been installed into the output cache's `nar/` directory.
pub(in crate::registry::nixcache) struct StagedSeedNar {
    /// Canonical `sha256:...` hash of the exact staged NAR file bytes.
    pub(in crate::registry::nixcache) file_hash: String,
    /// Exact byte length of the staged NAR file.
    pub(in crate::registry::nixcache) file_size: u64,
    /// Final path inside `<output_dir>/nar/`.
    pub(in crate::registry::nixcache) nar_path: PathBuf,
    /// Whether `nar_path` shares an inode with the read-only seed file.
    pub(in crate::registry::nixcache) hardlinked: bool,
}

impl SeedCache {
    /// Opens a predecessor static cache or finalized release bundle directory.
    ///
    /// # Errors
    ///
    /// Returns an error when `seed_dir` is not an existing directory or when a
    /// bundle layout's manifest cannot be read or parsed.
    pub(in crate::registry::nixcache) fn open(seed_dir: &Path) -> Result<Self> {
        let meta = std::fs::symlink_metadata(seed_dir)
            .with_context(|| format!("inspecting predecessor cache {}", seed_dir.display()))?;
        if !meta.file_type().is_dir() {
            bail!(
                "predecessor cache is not a directory: {}",
                seed_dir.display()
            );
        }

        let bundle_narinfo_dir = seed_dir.join("cache").join("narinfo");
        let layout = if std::fs::symlink_metadata(&bundle_narinfo_dir)
            .is_ok_and(|metadata| metadata.file_type().is_dir())
        {
            let nar_paths_by_hash = load_bundle_nar_index(seed_dir)?;
            SeedLayout::ReleaseBundle { nar_paths_by_hash }
        } else {
            SeedLayout::StaticCache
        };

        Ok(Self {
            root: seed_dir.to_path_buf(),
            layout,
        })
    }

    /// Cheap presence probe used to size worker permits before full verification.
    pub(in crate::registry::nixcache) fn has_candidate(&self, info: &CachePathInfo) -> bool {
        let hash = store_hash(&info.path);
        match &self.layout {
            SeedLayout::StaticCache => self.root.join(format!("{hash}.narinfo")).is_file(),
            SeedLayout::ReleaseBundle { nar_paths_by_hash } => {
                nar_paths_by_hash.contains_key(hash)
                    && self
                        .root
                        .join("cache")
                        .join("narinfo")
                        .join(format!("{hash}.narinfo"))
                        .is_file()
            }
        }
    }

    /// Verifies and stages a matching predecessor NAR into `output_dir/nar/`.
    ///
    /// Returns `None` on any missing file, symlink, metadata difference, size
    /// mismatch, compressed hash mismatch, or decompressed NAR mismatch so the
    /// caller falls back to compressing from `/nix/store`.
    pub(in crate::registry::nixcache) fn try_stage_verified_nar(
        &self,
        info: &CachePathInfo,
        compression: NarCompression,
        output_dir: &Path,
    ) -> Option<StagedSeedNar> {
        let hash = store_hash(&info.path);
        let narinfo_path = match &self.layout {
            SeedLayout::StaticCache => self.root.join(format!("{hash}.narinfo")),
            SeedLayout::ReleaseBundle { .. } => self
                .root
                .join("cache")
                .join("narinfo")
                .join(format!("{hash}.narinfo")),
        };

        let text = aos_fs::read_regular_to_string(
            &narinfo_path,
            aos_fs::RegularReadOptions::nofollow(MAX_NARINFO_BYTES),
        )
        .ok()?;
        let existing = aos_nar::info::parse(&text).ok()?;

        if existing.store_path != info.path
            || existing.nar_size != info.nar_size
            || existing.compression != compression.name()
        {
            return None;
        }
        let expected_nar_hex = canonical_sha256_hex(&info.nar_hash).ok()?;
        let seed_nar_hex = canonical_sha256_hex(&existing.nar_hash).ok()?;
        if seed_nar_hex != expected_nar_hex {
            return None;
        }
        if !references_match(&existing.references, &info.references) {
            return None;
        }

        let declared_file_hash = existing.file_hash.as_deref()?;
        let declared_file_size = existing.file_size?;
        let declared_file_hex = canonical_sha256_hex(declared_file_hash).ok()?;
        let expected_url = nar_url(&info.path, declared_file_hash, compression).ok()?;
        if existing.url != expected_url {
            return None;
        }
        let nar_name = expected_url.strip_prefix("nar/")?;
        if nar_name.is_empty() || nar_name.contains('/') {
            return None;
        }

        let seed_nar_path = match &self.layout {
            SeedLayout::StaticCache => self.root.join("nar").join(nar_name),
            SeedLayout::ReleaseBundle { nar_paths_by_hash } => nar_paths_by_hash.get(hash)?.clone(),
        };

        let seed_file =
            aos_fs::open_regular(&seed_nar_path, aos_fs::OpenRegularOptions::nofollow()).ok()?;
        let seed_meta = seed_file.metadata().ok()?;
        if !seed_meta.is_file() || seed_meta.len() != declared_file_size {
            return None;
        }

        let final_nar_path = output_dir.join("nar").join(nar_name);
        let identity = ExpectedSeedIdentity {
            file_hash_hex: &declared_file_hex,
            file_size: declared_file_size,
            nar_hash_hex: &expected_nar_hex,
            nar_size: info.nar_size,
            compression,
        };

        // Hard-link only read-only regular files so downstream release assembly
        // never encounters a writable multi-link payload file.
        if is_read_only_file(&seed_meta) {
            let pending_path = output_dir
                .join("nar")
                .join(format!(".{hash}.{}.seed.pending", compression.extension()));
            let _ = std::fs::remove_file(&pending_path);
            match std::fs::hard_link(&seed_nar_path, &pending_path) {
                Ok(()) => {
                    let result = verify_linked_file(&pending_path, &identity).and_then(
                        |(file_hash, file_size)| {
                            std::fs::rename(&pending_path, &final_nar_path)?;
                            Ok(StagedSeedNar {
                                file_hash,
                                file_size,
                                nar_path: final_nar_path.clone(),
                                hardlinked: true,
                            })
                        },
                    );
                    match result {
                        Ok(staged) => return Some(staged),
                        Err(_) => {
                            let _ = std::fs::remove_file(&pending_path);
                            return None;
                        }
                    }
                }
                Err(error) if is_link_fallback_error(&error) => {
                    // Cross-device or link-restricted filesystem: fall through
                    // to verified single-pass copy using the already-open file.
                }
                Err(_) => return None,
            }
        }

        copy_and_verify_seed(seed_file, &final_nar_path, &identity).ok()
    }
}

struct ExpectedSeedIdentity<'a> {
    file_hash_hex: &'a str,
    file_size: u64,
    nar_hash_hex: &'a str,
    nar_size: u64,
    compression: NarCompression,
}

fn verify_linked_file(
    pending_path: &Path,
    expected: &ExpectedSeedIdentity<'_>,
) -> Result<(String, u64)> {
    let mut linked = aos_fs::open_regular(pending_path, aos_fs::OpenRegularOptions::nofollow())?;
    stream_verify_and_optionally_copy(&mut linked, Option::<&mut io::Sink>::None, expected)
}

fn copy_and_verify_seed(
    mut seed_file: File,
    final_nar_path: &Path,
    expected: &ExpectedSeedIdentity<'_>,
) -> Result<StagedSeedNar> {
    let mut staged = aos_fs::StagedFile::new(
        final_nar_path,
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )?;
    let (file_hash, file_size) = {
        let mut out = BufWriter::new(staged.as_file_mut());
        let verified = stream_verify_and_optionally_copy(&mut seed_file, Some(&mut out), expected)?;
        out.flush()?;
        verified
    };
    staged.persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::None)?;
    Ok(StagedSeedNar {
        file_hash,
        file_size,
        nar_path: final_nar_path.to_path_buf(),
        hardlinked: false,
    })
}

/// Streams `reader` once, verifying both compressed `(FileHash, FileSize)` and
/// decompressed `(NarHash, NarSize)`, while optionally copying raw bytes into
/// `copy_to`.
fn stream_verify_and_optionally_copy<R: io::Read, W: io::Write>(
    reader: &mut R,
    mut copy_to: Option<&mut W>,
    expected: &ExpectedSeedIdentity<'_>,
) -> Result<(String, u64)> {
    let mut compressed_hasher = Sha256::new();
    let mut compressed_size = 0_u64;

    let mut payload_verifier = PayloadVerifier::new(expected.compression, expected.nar_size)?;
    let mut buffer = vec![0_u8; VERIFY_BUFFER_BYTES];

    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let chunk = &buffer[..count];
        compressed_size = compressed_size.saturating_add(count as u64);
        if compressed_size > expected.file_size {
            bail!("seed NAR exceeds declared FileSize");
        }
        compressed_hasher.update(chunk);
        if let Some(dest) = copy_to.as_deref_mut() {
            dest.write_all(chunk)?;
        }
        payload_verifier.write_chunk(chunk)?;
    }

    if compressed_size != expected.file_size {
        bail!("seed NAR FileSize mismatch");
    }
    let actual_file_hex = hex::encode(compressed_hasher.finalize());
    if actual_file_hex != expected.file_hash_hex {
        bail!("seed NAR FileHash mismatch");
    }

    let (actual_nar_hex, actual_nar_size) = payload_verifier.finish()?;
    if actual_nar_size != expected.nar_size || actual_nar_hex != expected.nar_hash_hex {
        bail!("seed NAR decompressed identity mismatch");
    }

    Ok((format!("sha256:{actual_file_hex}"), compressed_size))
}

enum PayloadVerifier {
    Plain(BoundedSha256Writer),
    Zstd(zstd::stream::write::Decoder<'static, BoundedSha256Writer>),
}

impl PayloadVerifier {
    fn new(compression: NarCompression, max_nar_size: u64) -> Result<Self> {
        let bounded = BoundedSha256Writer::new(max_nar_size);
        match compression {
            NarCompression::None => Ok(Self::Plain(bounded)),
            NarCompression::Zstd => Ok(Self::Zstd(
                zstd::stream::write::Decoder::new(bounded)
                    .context("initializing zstd seed decoder")?,
            )),
            NarCompression::Xz => bail!("static cache seed verification does not accept xz"),
        }
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        match self {
            Self::Plain(writer) => writer.write_all(chunk)?,
            Self::Zstd(decoder) => decoder.write_all(chunk)?,
        }
        Ok(())
    }

    fn finish(self) -> Result<(String, u64)> {
        let bounded = match self {
            Self::Plain(writer) => writer,
            Self::Zstd(mut decoder) => {
                decoder.flush()?;
                decoder.into_inner()
            }
        };
        Ok(bounded.finalize())
    }
}

/// SHA-256 sink that fails immediately if decoded output exceeds `max_bytes`.
struct BoundedSha256Writer {
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
}

impl BoundedSha256Writer {
    fn new(max_bytes: u64) -> Self {
        Self {
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
        }
    }

    fn finalize(self) -> (String, u64) {
        (hex::encode(self.hasher.finalize()), self.written)
    }
}

impl io::Write for BoundedSha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            return Err(io::Error::other(
                "decoded seed NAR exceeds declared NarSize",
            ));
        }
        self.hasher.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn references_match(seed_references: &[String], live_references: &[String]) -> bool {
    let seed = seed_references
        .iter()
        .map(|reference| aos_nar::info::basename(reference))
        .collect::<BTreeSet<_>>();
    let live = live_references
        .iter()
        .map(|reference| aos_nar::info::basename(reference))
        .collect::<BTreeSet<_>>();
    seed.len() == seed_references.len() && seed == live
}

fn load_bundle_nar_index(bundle_dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let manifest_path = bundle_dir.join("release-manifest.json");
    let bytes = aos_fs::read_regular(
        &manifest_path,
        aos_fs::RegularReadOptions::nofollow(MAX_SEED_MANIFEST_BYTES),
    )
    .with_context(|| {
        format!(
            "reading predecessor bundle manifest {}",
            manifest_path.display()
        )
    })?;

    let artifacts = if let Ok(envelope) = serde_json::from_slice::<SeedManifestEnvelope>(&bytes) {
        envelope.payload.artifacts
    } else {
        serde_json::from_slice::<SeedManifestPayload>(&bytes)
            .with_context(|| {
                format!(
                    "parsing predecessor bundle manifest {}",
                    manifest_path.display()
                )
            })?
            .artifacts
    };

    let mut index = BTreeMap::new();
    for artifact in artifacts {
        if !is_safe_relative_path(&artifact.path) {
            continue;
        }
        for relationship in &artifact.relationships {
            if relationship.relation == "authenticated-by"
                && let Some(hash) = relationship.target.strip_prefix("narinfo/")
                && !hash.is_empty()
                && !hash.contains('/')
            {
                index
                    .entry(hash.to_owned())
                    .or_insert_with(|| bundle_dir.join(&artifact.path));
            }
        }
    }
    Ok(index)
}

fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

#[cfg(unix)]
fn is_read_only_file(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    metadata.mode() & 0o222 == 0
}

#[cfg(not(unix))]
fn is_read_only_file(metadata: &std::fs::Metadata) -> bool {
    metadata.permissions().readonly()
}

fn is_link_fallback_error(error: &io::Error) -> bool {
    use io::ErrorKind;

    if matches!(
        error.kind(),
        ErrorKind::CrossesDevices | ErrorKind::PermissionDenied | ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(code)
                if code == rustix::io::Errno::XDEV.raw_os_error()
                    || code == rustix::io::Errno::PERM.raw_os_error()
                    || code == rustix::io::Errno::ACCESS.raw_os_error()
                    || code == rustix::io::Errno::NOSYS.raw_os_error()
                    || code == rustix::io::Errno::OPNOTSUPP.raw_os_error()
                    || code == rustix::io::Errno::MLINK.raw_os_error()
                    || code == rustix::io::Errno::ROFS.raw_os_error()
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}
