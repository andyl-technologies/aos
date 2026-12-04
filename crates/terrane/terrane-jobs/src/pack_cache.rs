//! Local disk cache for verified Terrane HTTP gateway packs and atomic file
//! writes.
//!
//! Tracks `(domain, pack_id)` entries under `<root>/<domain>/index.txt` and
//! `<root>/<domain>/<hex>.pack` so read commands across both `terrane-jobs` and
//! `terrane-cli` can resolve and fetch missing packs over `https://` gateways
//! via `GET /v1/<domain>/packs/<id>`.
//!
//! # On-disk layout
//!
//! ```text
//! <cache-root>/
//!   <domain>/
//!     index.txt        newline-delimited `blake3:<64-hex>` pack digests
//!     .index.lock      advisory lock file guarding index updates
//!     <64-hex>.pack    verified raw pack bytes
//! ```

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{format_digest, hex_decode, hex_encode, object_id, parse_digest};
use terrane_format::domain::Domain;
use terrane_store::http::HttpGatewayClient;
use thiserror::Error;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Category of failure returned by [`GatewayPackCache`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackCacheErrorKind {
    /// Invalid domain encoding or digest verification failure on a fetched pack.
    Corrupt,
    /// Network, gateway transport, or local store availability failure.
    Unavailable,
}

/// Error returned while indexing, reading, or fetching cached gateway packs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct PackCacheError {
    /// Machine-readable error category for mapping into caller error types.
    pub kind: PackCacheErrorKind,
    /// Human-readable error diagnostic.
    pub message: String,
}

impl PackCacheError {
    /// Constructs a [`PackCacheError`] categorized as [`PackCacheErrorKind::Corrupt`].
    #[must_use]
    pub fn corrupt(message: impl Into<String>) -> Self {
        Self {
            kind: PackCacheErrorKind::Corrupt,
            message: message.into(),
        }
    }

    /// Constructs a [`PackCacheError`] categorized as [`PackCacheErrorKind::Unavailable`].
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: PackCacheErrorKind::Unavailable,
            message: message.into(),
        }
    }
}

/// Atomically writes `bytes` to `path` by writing to a unique sibling temporary
/// file in the same parent directory and renaming it into place.
///
/// # Errors
///
/// Returns any filesystem I/O error encountered while creating the parent
/// directory, writing the temporary file, or renaming it to `path`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.{}.{seq}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("terrane"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);

    if let Err(err) = fs::write(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn current_euid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        fs::metadata("/proc/self").ok().map(|m| m.uid())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn fallback_gateway_pack_cache_dir() -> PathBuf {
    let suffix = current_euid().map_or_else(
        || format!("pid-{}", std::process::id()),
        |uid| uid.to_string(),
    );
    PathBuf::from(format!("/tmp/terrane-gateway-packs-{suffix}"))
}

fn ensure_private_fallback_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }

    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("cache directory {} is not a real directory", dir.display()),
        ));
    }

    #[cfg(unix)]
    {
        if let Some(expected_uid) = current_euid()
            && meta.uid() != expected_uid
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "cache directory {} is owned by uid {}, expected {expected_uid}",
                    dir.display(),
                    meta.uid()
                ),
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "cache directory {} has overly broad permissions {:04o}",
                    dir.display(),
                    meta.mode() & 0o777
                ),
            ));
        }
    }

    Ok(())
}

fn resolve_gateway_pack_cache_dir(
    pack_cache: Option<String>,
    xdg_cache: Option<String>,
    home: Option<String>,
) -> PathBuf {
    if let Some(dir) = pack_cache.filter(|s| !s.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = xdg_cache.filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("terrane").join("gateway-packs");
    }
    if let Some(home_dir) = home.filter(|s| !s.is_empty()) {
        return PathBuf::from(home_dir)
            .join(".cache")
            .join("terrane")
            .join("gateway-packs");
    }

    let dir = fallback_gateway_pack_cache_dir();
    let _ = ensure_private_fallback_dir(&dir);
    dir
}

fn parse_pack_digest(raw: &str) -> Option<Digest> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(digest) = parse_digest(trimmed) {
        return Some(digest);
    }
    if trimmed.len() == 64
        && let Ok(bytes) = hex_decode(trimmed)
    {
        return Digest::try_from(bytes.as_slice()).ok();
    }
    None
}

/// Local disk cache of gateway pack identifiers and verified pack bytes.
///
/// Tracks `(domain, pack_id)` entries under `<root>/<domain>/index.txt` and
/// `<root>/<domain>/<hex>.pack` so read commands (`diff`, `checkout`, `blame`,
/// `pull`, `mount`, and job runners) can resolve and fetch missing packs over
/// `https://` gateways via `GET /v1/<domain>/packs/<id>`.
#[derive(Debug, Clone)]
pub struct GatewayPackCache {
    root: PathBuf,
    extra_pack_ids: Vec<Digest>,
}

impl GatewayPackCache {
    /// Constructs a [`GatewayPackCache`] rooted at `root` with optional
    /// additional pack digests to consult on reads.
    #[must_use]
    pub fn new(root: PathBuf, extra_pack_ids: Vec<Digest>) -> Self {
        Self {
            root,
            extra_pack_ids,
        }
    }

    /// Constructs a [`GatewayPackCache`] from process environment variables
    /// (`TERRANE_PACK_CACHE`, `XDG_CACHE_HOME`, `HOME`, and
    /// `TERRANE_GATEWAY_PACK_IDS`).
    #[must_use]
    pub fn from_env() -> Self {
        let root = resolve_gateway_pack_cache_dir(
            std::env::var("TERRANE_PACK_CACHE").ok(),
            std::env::var("XDG_CACHE_HOME").ok(),
            std::env::var("HOME").ok(),
        );
        let extra_pack_ids = std::env::var("TERRANE_GATEWAY_PACK_IDS")
            .ok()
            .map(|raw| raw.split(',').filter_map(parse_pack_digest).collect())
            .unwrap_or_default();
        Self {
            root,
            extra_pack_ids,
        }
    }

    /// Returns the local cache root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Records `(domain, pack_id)` in the cache index and stores `pack_bytes`
    /// atomically on disk, overwriting any corrupt cached copy and locking
    /// `index.txt` updates with an advisory file lock.
    pub fn record_pack(&self, domain: &Domain, pack_id: Digest, pack_bytes: &[u8]) {
        if self.root == fallback_gateway_pack_cache_dir()
            && ensure_private_fallback_dir(&self.root).is_err()
        {
            return;
        }
        let Ok(dom_str) = domain.render() else {
            return;
        };
        let domain_dir = self.root.join(dom_str);
        if fs::create_dir_all(&domain_dir).is_err() {
            return;
        }

        let pack_path = domain_dir.join(format!("{}.pack", hex_encode(pack_id.as_bytes())));
        let already_valid =
            fs::read(&pack_path).is_ok_and(|b| object_id(Kind::Pack, &b) == pack_id);
        if !already_valid {
            let _ = atomic_write_bytes(&pack_path, pack_bytes);
        }

        let lock_path = domain_dir.join(".index.lock");
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .ok();
        if let Some(ref lf) = lock_file {
            let _ = lf.lock();
        }

        let index_path = domain_dir.join("index.txt");
        let mut ids = BTreeSet::new();
        if let Ok(existing) = fs::read_to_string(&index_path) {
            for line in existing.lines() {
                if let Some(d) = parse_pack_digest(line) {
                    ids.insert(d);
                }
            }
        }
        if ids.insert(pack_id) {
            let mut rendered = String::new();
            for id in &ids {
                rendered.push_str(&format_digest(id));
                rendered.push('\n');
            }
            let _ = atomic_write_bytes(&index_path, rendered.as_bytes());
        }

        if let Some(lf) = lock_file {
            let _ = lf.unlock();
        }
    }

    /// Returns all known pack digests for `domain` from the local index,
    /// cached `.pack` files, and configured extra pack digests.
    ///
    /// # Errors
    ///
    /// Returns [`PackCacheError`] with [`PackCacheErrorKind::Corrupt`] if
    /// `domain` fails to render.
    pub fn known_pack_ids(&self, domain: &Domain) -> Result<BTreeSet<Digest>, PackCacheError> {
        let dom_str = domain
            .render()
            .map_err(|err| PackCacheError::corrupt(err.to_string()))?;
        let domain_dir = self.root.join(dom_str);
        let mut ids: BTreeSet<Digest> = self.extra_pack_ids.iter().copied().collect();

        let index_path = domain_dir.join("index.txt");
        if let Ok(contents) = fs::read_to_string(&index_path) {
            for line in contents.lines() {
                if let Some(d) = parse_pack_digest(line) {
                    ids.insert(d);
                }
            }
        }

        if let Ok(entries) = fs::read_dir(&domain_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && let Some(hex_stem) = name.strip_suffix(".pack")
                    && let Some(d) = parse_pack_digest(hex_stem)
                {
                    ids.insert(d);
                }
            }
        }

        Ok(ids)
    }

    /// Loads every known pack for `domain` from local disk, fetching any
    /// missing pack over `client` via `get_pack`, verifying its BLAKE3 pack
    /// digest, and caching verified bytes locally.
    ///
    /// # Errors
    ///
    /// Returns [`PackCacheError`] with [`PackCacheErrorKind::Unavailable`] on
    /// gateway transport failure or [`PackCacheErrorKind::Corrupt`] if a
    /// fetched pack fails digest verification or `domain` is invalid.
    pub async fn load_or_fetch_packs(
        &self,
        client: &HttpGatewayClient,
        domain: &Domain,
    ) -> Result<Vec<(Digest, Vec<u8>)>, PackCacheError> {
        let dom_str = domain
            .render()
            .map_err(|err| PackCacheError::corrupt(err.to_string()))?;
        let domain_dir = self.root.join(dom_str);
        let ids = self.known_pack_ids(domain)?;

        let mut packs = Vec::with_capacity(ids.len());
        for pack_id in ids {
            let pack_path = domain_dir.join(format!("{}.pack", hex_encode(pack_id.as_bytes())));
            if let Ok(cached) = fs::read(&pack_path)
                && object_id(Kind::Pack, &cached) == pack_id
            {
                packs.push((pack_id, cached));
                continue;
            }

            if let Some((fetched, _store_now)) = client
                .get_pack(domain, pack_id, None)
                .await
                .map_err(|err| PackCacheError::unavailable(err.to_string()))?
            {
                let actual = object_id(Kind::Pack, &fetched);
                if actual != pack_id {
                    return Err(PackCacheError::corrupt(format!(
                        "gateway pack {} digest mismatch (computed {})",
                        format_digest(&pack_id),
                        format_digest(&actual)
                    )));
                }
                let bytes = fetched.to_vec();
                self.record_pack(domain, pack_id, &bytes);
                packs.push((pack_id, bytes));
            }
        }

        Ok(packs)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn gateway_pack_cache_dir_resolution_precedence() {
        assert_eq!(
            resolve_gateway_pack_cache_dir(
                Some("/override/packs".to_owned()),
                Some("/xdg".to_owned()),
                Some("/home/user".to_owned()),
            ),
            PathBuf::from("/override/packs")
        );
        assert_eq!(
            resolve_gateway_pack_cache_dir(
                None,
                Some("/xdg".to_owned()),
                Some("/home/user".to_owned()),
            ),
            PathBuf::from("/xdg/terrane/gateway-packs")
        );
        assert_eq!(
            resolve_gateway_pack_cache_dir(None, None, Some("/home/user".to_owned())),
            PathBuf::from("/home/user/.cache/terrane/gateway-packs")
        );
        assert_eq!(
            resolve_gateway_pack_cache_dir(None, None, None),
            fallback_gateway_pack_cache_dir()
        );
    }

    #[test]
    fn gateway_pack_cache_overwrites_corrupt_pack_and_indexes_roundtrip() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let pack_bytes = b"fake-pack-bytes";
        let pack_id = object_id(Kind::Pack, pack_bytes);
        let extra_id = Digest::from([0x7Au8; 32]);

        let pack_path = tmp
            .path()
            .join("public")
            .join(format!("{}.pack", hex_encode(pack_id.as_bytes())));
        assert!(fs::create_dir_all(tmp.path().join("public")).is_ok());
        assert!(fs::write(&pack_path, b"corrupt-bytes").is_ok());

        let cache = GatewayPackCache::new(tmp.path().to_path_buf(), vec![extra_id]);
        assert_eq!(cache.root(), tmp.path());
        cache.record_pack(&Domain::Public, pack_id, pack_bytes);
        assert_eq!(
            fs::read(&pack_path).ok().as_deref(),
            Some(pack_bytes.as_slice())
        );

        let Ok(ids) = cache.known_pack_ids(&Domain::Public) else {
            panic!("known_pack_ids failed");
        };
        assert!(ids.contains(&pack_id));
        assert!(ids.contains(&extra_id));
    }

    #[test]
    fn atomic_write_bytes_creates_parents_and_replaces_existing() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let target = tmp.path().join("nested").join("state.json");
        assert!(atomic_write_bytes(&target, b"first").is_ok());
        assert_eq!(fs::read(&target).ok().as_deref(), Some(b"first".as_slice()));

        assert!(atomic_write_bytes(&target, b"second").is_ok());
        assert_eq!(
            fs::read(&target).ok().as_deref(),
            Some(b"second".as_slice())
        );
    }
}
