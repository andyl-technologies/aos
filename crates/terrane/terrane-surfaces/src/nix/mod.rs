//! Nix binary-cache surface and HTTP staging state machine
//! (`Terrane.Nix.Cache`, `Terrane.Nix.Serve`).
//!
//! # Tree layout
//!
//! ```text
//! store/<hash>-<name>     the unpacked store path subtree
//! narinfo/<hash>          the uploaded narinfo text verbatim
//! ```
//!
//! Archives are never stored twice: `GET /nar/<narhash>.nar` resolves
//! `<narhash>` in O(log N) via [`NarHashIndex`] and streams the canonical NAR
//! directly from `store/<base>`. Uploads may arrive in either order, compressed
//! with `.nar.zst` or `.nar.xz` or uncompressed `.nar`.

mod staging;

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Write};

use terrane_authz::Verb;
use terrane_cache_core::layout::{CacheContents, erase_entry, find_entry, insert_entry};
use terrane_core::ident::sha256_hash;
use terrane_core::tree::Node;
use terrane_nar::base32;
use terrane_nar::nar::{self, Lit};
use terrane_nar::narinfo::{self, Facts, KEY_SIG, Narinfo, Problem as NarinfoProblem};
use terrane_nar::store_path::{DEFAULT_STORE_DIR, HASH_LENGTH};
use thiserror::Error;

pub use staging::{NixState, fetch, handle, new_signatures, prune, request, tick};

/// Top-level directory holding unpacked Nix store paths (`store`).
pub const STORE_DIR_NAME: &[u8] = b"store";

/// Top-level directory holding raw uploaded `.narinfo` files (`narinfo`).
pub const INFO_DIR_NAME: &[u8] = b"narinfo";

/// Maximum duration (in seconds) an incomplete two-part upload stays staged
/// (`Terrane.Nix.Cache.stagingLimit`).
pub const STAGING_LIMIT: u64 = 3600;

/// Default maximum decompressed NAR size accepted by [`ProductionDecompressor`]
/// (512 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Maximum aggregate bytes retained across staged incomplete uploads in
/// [`NixState`] (256 MiB).
pub const MAX_STAGED_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of staged archives or narinfos retained concurrently in
/// [`NixState`].
pub const MAX_STAGED_ENTRIES: usize = 256;

/// Configuration of one Nix binary cache (`Terrane.Nix.Cache.Config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Store directory prefix (stock Nix uses `/nix/store`).
    pub store_dir: Vec<u8>,
    /// Priority advertised in `/nix-cache-info` (lower is preferred).
    pub priority: u64,
    /// Whether narinfos may reference store paths absent from the cache.
    pub allow_dangling: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            store_dir: DEFAULT_STORE_DIR.to_vec(),
            priority: 40,
            allow_dangling: false,
        }
    }
}

/// HTTP methods supported by the Nix binary-cache surface
/// (`Terrane.Nix.Cache.Method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

/// Supported NAR upload compressions (`Terrane.Nix.Cache.Compression`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Compression {
    /// Uncompressed `.nar`.
    None,
    /// Zstandard-compressed `.nar.zst`.
    Zstd,
    /// XZ-compressed `.nar.xz`.
    Xz,
}

impl Compression {
    /// Returns the URL filename suffix for this compression format.
    #[must_use]
    pub const fn suffix(self) -> &'static [u8] {
        match self {
            Self::None => b".nar",
            Self::Zstd => b".nar.zst",
            Self::Xz => b".nar.xz",
        }
    }
}

/// Abstract decompressor for uploaded NAR archive bodies.
pub trait Decompressor {
    /// Decompresses `body` according to `compression`, returning `None` if
    /// unsupported or corrupt.
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>>;
}

/// Default decompressor accepting only uncompressed `.nar` bodies
/// (`Terrane.Nix.Cache.plainDecompress`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainDecompressor;

impl Decompressor for PlainDecompressor {
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>> {
        match compression {
            Compression::None => Some(body.to_vec()),
            Compression::Zstd | Compression::Xz => None,
        }
    }
}

/// Deterministic lookup-table decompressor used by formal conformance tests.
#[derive(Debug, Default, Clone)]
pub struct TableDecompressor {
    entries: BTreeMap<(Compression, Vec<u8>), Vec<u8>>,
}

impl TableDecompressor {
    /// Creates an empty lookup-table decompressor.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Registers `(compression, compressed_body) -> uncompressed_nar`.
    pub fn insert(&mut self, compression: Compression, compressed: Vec<u8>, nar: Vec<u8>) {
        self.entries.insert((compression, compressed), nar);
    }
}

impl Decompressor for TableDecompressor {
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>> {
        match compression {
            Compression::None => Some(body.to_vec()),
            Compression::Zstd | Compression::Xz => {
                self.entries.get(&(compression, body.to_vec())).cloned()
            }
        }
    }
}

struct BoundedWriter {
    out: Vec<u8>,
    max_bytes: usize,
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next_len = self.out.len().checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "decompressed size overflow")
        })?;
        if next_len > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed payload exceeds limit",
            ));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Production NAR decompressor supporting uncompressed `.nar`, Zstandard
/// `.nar.zst`, and XZ `.nar.xz` uploads with a streaming decompressed byte cap.
#[derive(Debug, Clone, Copy)]
pub struct ProductionDecompressor {
    max_bytes: usize,
}

/// Backwards-compatible alias for [`ProductionDecompressor`].
pub type ZstdDecompressor = ProductionDecompressor;

impl Default for ProductionDecompressor {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }
}

impl ProductionDecompressor {
    /// Creates a production decompressor bounded to `max_bytes` of output.
    #[must_use]
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Self { max_bytes }
    }
}

impl Decompressor for ProductionDecompressor {
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>> {
        match compression {
            Compression::None => {
                if body.len() > self.max_bytes {
                    return None;
                }
                Some(body.to_vec())
            }
            Compression::Zstd => {
                let decoder = zstd::stream::read::Decoder::new(body).ok()?;
                let limit = u64::try_from(self.max_bytes).ok()?.saturating_add(1);
                let mut out = Vec::new();
                decoder.take(limit).read_to_end(&mut out).ok()?;
                if out.len() > self.max_bytes {
                    return None;
                }
                Some(out)
            }
            Compression::Xz => {
                let mut reader = Cursor::new(body);
                let mut writer = BoundedWriter {
                    out: Vec::new(),
                    max_bytes: self.max_bytes,
                };
                lzma_rs::xz_decompress(&mut reader, &mut writer).ok()?;
                Some(writer.out)
            }
        }
    }
}

/// Parsed Nix binary-cache URL target (`Terrane.Nix.Cache.Target`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `/nix-cache-info`.
    CacheInfo,
    /// `/<32-char hash>.narinfo`.
    Narinfo(Vec<u8>),
    /// `/nar/<52-char hash>.nar[.zst|.xz]`.
    Nar {
        /// 52-character Nix base-32 digest from the request URL.
        nar_hash: Vec<u8>,
        /// Wire compression indicated by the URL suffix.
        compression: Compression,
    },
}

impl Target {
    /// Formats the canonical request path of this target
    /// (`Terrane.Nix.Cache.Target.path`).
    #[must_use]
    pub fn path(&self) -> Vec<u8> {
        match self {
            Self::CacheInfo => b"/nix-cache-info".to_vec(),
            Self::Narinfo(hash) => {
                let mut out = Vec::with_capacity(1 + hash.len() + 8);
                out.push(b'/');
                out.extend_from_slice(hash);
                out.extend_from_slice(b".narinfo");
                out
            }
            Self::Nar {
                nar_hash,
                compression,
            } => {
                let suffix = compression.suffix();
                let mut out = Vec::with_capacity(5 + nar_hash.len() + suffix.len());
                out.extend_from_slice(b"/nar/");
                out.extend_from_slice(nar_hash);
                out.extend_from_slice(suffix);
                out
            }
        }
    }

    /// Returns whether this target has valid hash lengths and Nix base-32
    /// characters (`Terrane.Nix.Cache.Target.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::CacheInfo => true,
            Self::Narinfo(hash) => {
                hash.len() == HASH_LENGTH && hash.iter().copied().all(base32::is_char)
            }
            Self::Nar { nar_hash, .. } => {
                nar_hash.len() == base32::encoded_len(32)
                    && nar_hash.iter().copied().all(base32::is_char)
            }
        }
    }
}

/// Parses a request URL path into a valid [`Target`]
/// (`Terrane.Nix.Cache.target`).
#[must_use]
pub fn parse_target(path: &[u8]) -> Option<Target> {
    let nar_len = base32::encoded_len(32);
    let nar_hash = path
        .get(5..)
        .map(|s| s[..s.len().min(nar_len)].to_vec())
        .unwrap_or_default();
    let info_hash = path
        .get(1..)
        .map(|s| s[..s.len().min(HASH_LENGTH)].to_vec())
        .unwrap_or_default();

    let candidates = [
        Target::CacheInfo,
        Target::Narinfo(info_hash),
        Target::Nar {
            nar_hash: nar_hash.clone(),
            compression: Compression::None,
        },
        Target::Nar {
            nar_hash: nar_hash.clone(),
            compression: Compression::Zstd,
        },
        Target::Nar {
            nar_hash,
            compression: Compression::Xz,
        },
    ];

    candidates
        .into_iter()
        .find(|candidate| candidate.is_valid() && candidate.path() == path)
}

/// Routed Nix binary-cache request (`Terrane.Nix.Cache.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `GET` a target.
    Get(Target),
    /// `HEAD` a target.
    Head(Target),
    /// `PUT /nar/<file_hash>.nar[.zst|.xz]`.
    PutNar {
        /// 52-char base-32 SHA-256 of the wire body from the URL.
        file_hash: Vec<u8>,
        /// Wire compression format.
        compression: Compression,
        /// Wire body bytes.
        body: Vec<u8>,
    },
    /// `PUT /<hash>.narinfo`.
    PutNarinfo {
        /// 32-char store path hash part from the URL.
        hash: Vec<u8>,
        /// Raw narinfo text bytes.
        body: Vec<u8>,
    },
    /// `DELETE /<hash>.narinfo`.
    Delete {
        /// 32-char store path hash part from the URL.
        hash: Vec<u8>,
    },
}

impl Request {
    /// Returns the Terrane authorization verb required for this request
    /// (`Terrane.Nix.Cache.verb`).
    #[must_use]
    pub const fn verb(&self) -> Verb {
        match self {
            Self::Get(_) | Self::Head(_) => Verb::Read,
            Self::PutNar { .. } | Self::PutNarinfo { .. } | Self::Delete { .. } => Verb::Commit,
        }
    }
}

/// Routes `(method, path, body)` into a [`Request`] (`Terrane.Nix.Cache.route`).
#[must_use]
pub fn route(method: Method, path: &[u8], body: &[u8]) -> Option<Request> {
    let target = parse_target(path)?;
    match (method, target) {
        (Method::Get, found) => Some(Request::Get(found)),
        (Method::Head, found) => Some(Request::Head(found)),
        (
            Method::Put,
            Target::Nar {
                nar_hash,
                compression,
            },
        ) => Some(Request::PutNar {
            file_hash: nar_hash,
            compression,
            body: body.to_vec(),
        }),
        (Method::Put, Target::Narinfo(hash)) => Some(Request::PutNarinfo {
            hash,
            body: body.to_vec(),
        }),
        (Method::Delete, Target::Narinfo(hash)) => Some(Request::Delete { hash }),
        _ => None,
    }
}

/// Surface write operation (`Terrane.Nix.Cache.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Adds a store path from its raw narinfo text and uncompressed canonical NAR.
    Put {
        /// Raw narinfo text.
        narinfo: Vec<u8>,
        /// Uncompressed canonical NAR bytes.
        nar: Vec<u8>,
    },
    /// Removes a store path by its 32-char hash part.
    Delete {
        /// 32-char hash part.
        hash: Vec<u8>,
    },
    /// Appends one `Sig` line value to an existing store path's narinfo.
    AddSignature {
        /// 32-char hash part.
        hash: Vec<u8>,
        /// Signature value (without the `Sig: ` prefix or trailing newline).
        signature: Vec<u8>,
    },
}

/// Reason a Nix binary-cache write or HTTP request was refused
/// (`Terrane.Nix.Cache.Error`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NixError {
    /// The uploaded narinfo failed parsing or validation.
    #[error("narinfo error: {0}")]
    Narinfo(#[from] NarinfoProblem),

    /// A compressed archive body failed decompression or was unsupported.
    #[error("failed to decompress archive body")]
    BadCompression,

    /// The archive was not a canonical NAR.
    #[error("archive is not a canonical NAR")]
    NotCanonical,

    /// The archive's SHA-256 did not match the expected hash.
    #[error("archive hash mismatch")]
    HashMismatch,

    /// The uncompressed archive byte length did not match `NarSize` or exceeded
    /// staging capacity.
    #[error("archive size mismatch")]
    SizeMismatch,

    /// A narinfo was uploaded under a hash part other than its own `StorePath`.
    #[error("narinfo uploaded under mismatched store-path hash")]
    WrongName,

    /// A referenced store path (given by base name) is missing from the cache.
    #[error("referenced store path is missing")]
    MissingReference(Vec<u8>),

    /// The requested store path does not exist in the cache.
    #[error("store path is absent")]
    Absent,

    /// Another store path still references the path being deleted.
    #[error("store path is still referenced")]
    Referenced,

    /// A signature to append is empty, contains a newline, or lacks `:`.
    #[error("malformed signature value")]
    BadSignature,

    /// The signature is already present on the stored narinfo.
    #[error("signature already present")]
    SignaturePresent,
}

/// HTTP response from the Nix binary-cache surface (`Terrane.Nix.Cache.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `GET` succeeded with response body (`200`).
    Ok(Vec<u8>),
    /// `HEAD` found the target (`200`).
    Present,
    /// `PUT` or `DELETE` succeeded (`200`).
    Done,
    /// Target not found (`404`).
    Absent,
    /// Request refused with an error (`400`, `404`, or `409`).
    Refused(NixError),
    /// Method/path combination unsupported (`405`).
    Unsupported,
}

impl Response {
    /// Returns the HTTP status code for this response
    /// (`Terrane.Nix.Cache.Response.status`).
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Ok(_) | Self::Present | Self::Done => 200,
            Self::Absent | Self::Refused(NixError::Absent) => 404,
            Self::Refused(NixError::Referenced | NixError::MissingReference(_)) => 409,
            Self::Refused(_) => 400,
            Self::Unsupported => 405,
        }
    }
}

/// Renders `/nix-cache-info` for `cfg` (`Terrane.Nix.Cache.cacheInfo`).
#[must_use]
pub fn cache_info(cfg: &Config) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"StoreDir: ");
    out.extend_from_slice(&cfg.store_dir);
    out.extend_from_slice(b"\nWantMassQuery: 1\nPriority: ");
    out.extend_from_slice(cfg.priority.to_string().as_bytes());
    out.push(b'\n');
    out
}

fn dir_at_root<'a>(name: &[u8], tree: &'a Node) -> &'a [(Vec<u8>, Node)] {
    match tree.child(name) {
        Some(Node::Dir(entries)) => entries.as_slice(),
        _ => &[],
    }
}

/// Returns the entries of `store/` (`Terrane.Nix.Cache.storeEntries`).
#[must_use]
pub fn store_entries(tree: &Node) -> &[(Vec<u8>, Node)] {
    dir_at_root(STORE_DIR_NAME, tree)
}

/// Returns the entries of `narinfo/` (`Terrane.Nix.Cache.infoEntries`).
#[must_use]
pub fn info_entries(tree: &Node) -> &[(Vec<u8>, Node)] {
    dir_at_root(INFO_DIR_NAME, tree)
}

fn rebuild(tree: &Node, infos: Vec<(Vec<u8>, Node)>, store: Vec<(Vec<u8>, Node)>) -> Node {
    match tree {
        Node::Dir(root) => {
            let with_store = insert_entry(root, STORE_DIR_NAME, Node::Dir(store));
            let with_infos = insert_entry(&with_store, INFO_DIR_NAME, Node::Dir(infos));
            Node::Dir(with_infos)
        }
        other => other.clone(),
    }
}

/// Returns whether the cache holds a narinfo entry for `hash`
/// (`Terrane.Nix.Cache.holds`).
#[must_use]
pub fn holds(tree: &Node, hash: &[u8]) -> bool {
    find_entry(info_entries(tree), hash).is_some()
}

/// Reads the raw uploaded narinfo text at `narinfo/<hash>`
/// (`Terrane.Nix.Cache.stored`).
#[must_use]
pub fn stored<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<Vec<u8>> {
    match tree.lookup(&[INFO_DIR_NAME, hash]) {
        Some(Node::File { content, .. }) => contents.read(content),
        _ => None,
    }
}

/// Reads and validates the narinfo stored under `hash`
/// (`Terrane.Nix.Cache.record`).
#[must_use]
pub fn record<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<(Narinfo, Facts)> {
    let text = stored(contents, tree, hash)?;
    narinfo::read(&cfg.store_dir, &text).ok()
}

/// Serializes the store path `store/<base>` into its canonical NAR bytes
/// (`Terrane.Nix.Cache.archive`).
#[must_use]
pub fn archive<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    base: &[u8],
) -> Option<Vec<u8>> {
    let node = find_entry(store_entries(tree), base)?;
    nar::serialize(|content_ref| contents.read(content_ref), node)
}

/// Serves `GET /<hash>.narinfo` (`Terrane.Nix.Cache.getNarinfo`).
#[must_use]
pub fn get_narinfo<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<Vec<u8>> {
    let text = stored(contents, tree, hash)?;
    let info = narinfo::parse(&text)?;
    Some(narinfo::serve(&info))
}

/// Secondary index mapping each 52-char `nar_hash` to `(hash_part -> base_name)`
/// so `GET /nar/<narhash>.nar` avoids O(N) `Nar.serialize` scans.
///
/// Entries for the same `nar_hash` are ordered by ascending `hash_part`, so
/// picking the first entry matches `Terrane.Nix.Cache.getNar`'s exact
/// specification order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NarHashIndex {
    by_nar_hash: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl NarHashIndex {
    /// Builds a fresh secondary index by scanning `narinfo/` once (reading only
    /// narinfo metadata and never serializing store subtrees).
    #[must_use]
    pub fn build<C: CacheContents + ?Sized>(cfg: &Config, contents: &C, tree: &Node) -> Self {
        let mut index = Self::default();
        for (hash_part, _) in info_entries(tree) {
            if let Some((_, facts)) = record(cfg, contents, tree, hash_part) {
                index.insert(facts.nar_hash, hash_part.clone(), facts.path.base());
            }
        }
        index
    }

    /// Inserts a mapping `nar_hash -> (hash_part, store_base_name)`.
    pub fn insert(&mut self, nar_hash: Vec<u8>, hash_part: Vec<u8>, base_name: Vec<u8>) {
        self.by_nar_hash
            .entry(nar_hash)
            .or_default()
            .insert(hash_part, base_name);
    }

    /// Removes `(nar_hash, hash_part)` from the index.
    pub fn remove(&mut self, nar_hash: &[u8], hash_part: &[u8]) {
        if let Some(paths) = self.by_nar_hash.get_mut(nar_hash) {
            paths.remove(hash_part);
            if paths.is_empty() {
                self.by_nar_hash.remove(nar_hash);
            }
        }
    }

    /// Returns the store path base names for `nar_hash` in ascending `hash_part`
    /// order.
    #[must_use]
    pub fn store_bases(&self, nar_hash: &[u8]) -> Vec<&[u8]> {
        self.by_nar_hash
            .get(nar_hash)
            .map(|paths| paths.values().map(Vec::as_slice).collect())
            .unwrap_or_default()
    }

    /// Resolves and serializes the first store path matching `nar_hash` in O(log N)
    /// index time, without scanning unrelated narinfos or archives.
    #[must_use]
    pub fn get_nar<C: CacheContents + ?Sized>(
        &self,
        contents: &C,
        tree: &Node,
        nar_hash: &[u8],
    ) -> Option<Vec<u8>> {
        let paths = self.by_nar_hash.get(nar_hash)?;
        for base in paths.values() {
            if let Some(nar) = archive(contents, tree, base) {
                return Some(nar);
            }
        }
        None
    }

    /// Returns whether any indexed store path for `nar_hash` is currently
    /// present in `tree` (checking `store/` presence without serializing).
    #[must_use]
    pub fn contains_served(&self, tree: &Node, nar_hash: &[u8]) -> bool {
        let Some(paths) = self.by_nar_hash.get(nar_hash) else {
            return false;
        };
        let store = store_entries(tree);
        paths.values().any(|base| find_entry(store, base).is_some())
    }

    /// Returns the declared `NarSize` of the first served store path matching
    /// `nar_hash` by inspecting its narinfo without serializing the archive.
    #[must_use]
    pub fn nar_size<C: CacheContents + ?Sized>(
        &self,
        cfg: &Config,
        contents: &C,
        tree: &Node,
        nar_hash: &[u8],
    ) -> Option<u64> {
        let paths = self.by_nar_hash.get(nar_hash)?;
        let store = store_entries(tree);
        for (hash_part, base) in paths {
            if find_entry(store, base).is_some()
                && let Some((_, facts)) = record(cfg, contents, tree, hash_part)
            {
                return Some(facts.nar_size);
            }
        }
        None
    }
}

/// Serves `GET /nar/<narhash>.nar` by scanning `narinfo/`
/// (`Terrane.Nix.Cache.getNar`).
#[must_use]
pub fn get_nar<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    nar_hash: &[u8],
) -> Option<Vec<u8>> {
    for (hash_part, _) in info_entries(tree) {
        if let Some((_, facts)) = record(cfg, contents, tree, hash_part)
            && facts.nar_hash.as_slice() == nar_hash
            && let Some(nar) = archive(contents, tree, &facts.path.base())
        {
            return Some(nar);
        }
    }
    None
}

/// Validates an upload without consulting the cache tree: checks narinfo
/// syntax/fields, canonical NAR syntax, SHA-256 `NarHash`, and `NarSize`
/// (`Terrane.Nix.Cache.admit`).
///
/// # Errors
///
/// Returns the first [`NixError`] failing validation.
pub fn admit(
    cfg: &Config,
    text: &[u8],
    nar_bytes: &[u8],
) -> Result<(Narinfo, Facts, Lit), NixError> {
    let (info, facts) = narinfo::read(&cfg.store_dir, text).map_err(NixError::Narinfo)?;
    let lit = nar::parse(nar_bytes).ok_or(NixError::NotCanonical)?;
    if base32::encode(&sha256_hash(nar_bytes)) != facts.nar_hash {
        return Err(NixError::HashMismatch);
    }
    let nar_len = u64::try_from(nar_bytes.len()).map_err(|_| NixError::SizeMismatch)?;
    if nar_len != facts.nar_size {
        return Err(NixError::SizeMismatch);
    }
    Ok((info, facts, lit))
}

fn missing_reference(cfg: &Config, tree: &Node, facts: &Facts) -> Option<Vec<u8>> {
    if cfg.allow_dangling {
        return None;
    }
    facts
        .references
        .iter()
        .find(|reference| reference.hash != facts.path.hash && !holds(tree, &reference.hash))
        .map(|reference| reference.base())
}

fn referenced<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> bool {
    info_entries(tree).iter().any(|(other_hash, _)| {
        if other_hash.as_slice() == hash {
            return false;
        }
        record(cfg, contents, tree, other_hash)
            .is_some_and(|(_, facts)| facts.references.iter().any(|r| r.hash.as_slice() == hash))
    })
}

/// Applies one Nix binary-cache surface write (`Terrane.Nix.Cache.apply`).
///
/// # Errors
///
/// Returns [`NixError`] if the write violates surface invariants.
pub fn apply<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    op: &Op,
    tree: &Node,
) -> Result<Node, NixError> {
    match op {
        Op::Put { narinfo: text, nar } => {
            let (_info, facts, lit) = admit(cfg, text, nar)?;
            if holds(tree, &facts.path.hash) {
                return Ok(tree.clone());
            }
            if let Some(base) = missing_reference(cfg, tree, &facts) {
                return Err(NixError::MissingReference(base));
            }
            let info_file = contents.file(text);
            let unpacked = nar::store(&mut |bytes| contents.write(bytes), &lit);
            let new_infos = insert_entry(info_entries(tree), &facts.path.hash, info_file);
            let new_store = insert_entry(store_entries(tree), &facts.path.base(), unpacked);
            Ok(rebuild(tree, new_infos, new_store))
        }
        Op::Delete { hash } => {
            let Some((_, facts)) = record(cfg, contents, tree, hash) else {
                return Err(NixError::Absent);
            };
            if !cfg.allow_dangling && referenced(cfg, contents, tree, hash) {
                return Err(NixError::Referenced);
            }
            let new_infos = erase_entry(info_entries(tree), hash);
            let new_store = erase_entry(store_entries(tree), &facts.path.base());
            Ok(rebuild(tree, new_infos, new_store))
        }
        Op::AddSignature { hash, signature } => {
            let Some((info, _)) = record(cfg, contents, tree, hash) else {
                return Err(NixError::Absent);
            };
            if !narinfo::valid_signature(signature) {
                return Err(NixError::BadSignature);
            }
            if narinfo::values(KEY_SIG, &info.lines)
                .iter()
                .any(|existing| existing == signature)
            {
                return Err(NixError::SignaturePresent);
            }
            let updated = narinfo::add_signature(&info, signature);
            let info_file = contents.file(&updated.text);
            let new_infos = insert_entry(info_entries(tree), hash, info_file);
            Ok(rebuild(tree, new_infos, store_entries(tree).to_vec()))
        }
    }
}

/// Applies a sequence of writes atomically, stopping at the first refusal
/// (`Terrane.Nix.Cache.applyAll`).
///
/// # Errors
///
/// Returns the first [`NixError`] encountered.
pub fn apply_all<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    ops: &[Op],
    tree: &Node,
) -> Result<Node, NixError> {
    let mut current = tree.clone();
    for op in ops {
        current = apply(cfg, contents, op, &current)?;
    }
    Ok(current)
}
